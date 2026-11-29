# ospfag: OSPF-aware attack graphs with incremental updates

This is the implementation for the paper plan in `../Network Attack Path Analysis Research Gaps v2.pdf`, built by following `../Implementation and testing plan.md`. It is written in Rust. An earlier Python version served as the reference while this was built; its answers on a fixed set of networks are kept in `tests/golden/`, and the Rust tests replay them.

The program reads a network (routers, links and OSPF costs, filters, subnets, machines and their weak points) and finds how an attacker can reach each goal. It covers attacks where the attacker takes over a router and lies in OSPF, so that other routers send traffic through it. When something changes, it updates the answer incrementally instead of starting again, and it proves the update is exact by checking it against a full rebuild.

## What is here

| Part | What it does | Where |
|---|---|---|
| Core | Network file and checks, network maker, per-router SPF with equal-cost next hops, two-direction reach, attack graph, batch and incremental solvers, what-if engine with undo, capability ladder C0 to C4 and F1, lab predictions | `crates/ospfag` (see its README) |
| Experiments | Scaling and speed-up, capability ladder, router criticality, a 100,000-change stress check, real topologies with real vulnerability data, figures and the results report | `crates/experiments` (`ospfag-exp`) |
| Real data | Downloads (with hashes) of Rocketfuel and Topology Zoo maps, NVD, CISA KEV and EPSS; builds analyzable networks from them. Data files are listed in `data/MANIFEST.md`, tool images and packages in `data/TOOLS.md` | `crates/ingest`, `data/`, `inputs/real/` |
| Lab | Checks the predictions against real FRRouting routers in Docker, including stateful routers and the prefix lie | `crates/lab`, `lab/` |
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

Change specs: `fail A B`, `cost A B N` (A's own cost towards B), `withdraw A B` (A stops advertising the A-B link), `prefix R S` (R advertises a more-specific prefix of subnet S).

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
.\target\release\ospfag-exp.exe plots; .\target\release\ospfag-exp.exe report
```

`ospfag-exp all` runs everything in that order. The lab and the baselines have their own programs and READMEs.

## Results

`results/RESULTS.md` is generated from the raw files by `ospfag-exp report`; nothing in it is typed by hand. The figures are in `results/figures/` (SVG; hover a mark in a browser to see its exact value). Runs made with the retired Python version are kept in `results/archive_python_runs/`.

## Limits

- Single-area OSPF; every router sees the same link-state database (assumptions A2 and A3).
- One lie per scenario in the ladder. Plans with several lies are hard in general (N2); the tests check them by exhaustive search on small gadgets only.
- Only routing events (failures, cost changes, withdrawals, lies) are wired into the what-if engine; filter and vulnerability changes need a rebuild.
- Stateful routers are judged exactly, per connection, by listing every forwarding path in both directions. That is exponential in the worst case (it stops with an error above a million paths), and it is used only for networks that have stateful routers; none of the generated or real-map networks do.
- The real-router lab checks routing, reach, management access, sessions on the path and the prefix lie. It does not run exploits, and "lie then stop lying" is not tested there.
- Vulnerability probabilities come from EPSS scores of CVEs matched to each service by product name; see `crates/ingest/README.md` for the matching rules and their known noise.
- Generated company networks and real backbone maps with generated company parts are not real company networks.
