# Baseline BL2: MulVAL

MulVAL is the standard Datalog attack-graph generator (Ou, Govindavajhala and Appel, USENIX Security
2005; Ou, Boyer and McQueen, CCS 2006). BL2 runs it on the same networks as our analyzer, at our
capability level **C0** (hosts only, routers not attackable, routing fixed), checks that both find the
same goals, and times MulVAL's full regeneration against our full build.

Files:

| Path | What |
|---|---|
| `baselines/mulval/Dockerfile` | Builds XSB and MulVAL from pinned sources (two stages) |
| `baselines/mulval/run_mulval.sh` | In the container: input on stdin, runs `graph_gen.sh -l`, prints times |
| `baselines/mulval/timed.sh` | In the container: timing wrapper installed as `xsb` and `java` on `PATH` |
| `baselines/mulval/build.sh` | Builds the image and prints versions and size |
| `crates/bl-mulval/` | Rust crate, binary `bl-mulval`: exporter, runner, comparison, bench |
| `results/bl_mulval/` | `compare.csv`, `timing.csv`, `bench_log.txt`, `bench_stdout.txt`, `nets/` (generated networks), `runs/<net>/` and `runs/<net>_all/` (MulVAL input, `VERTICES.CSV`/`ARCS.CSV` and logs; for inputs over 2 MB only the logs) |

## Build and run

```sh
docker build -t ospfag-mulval:1 baselines/mulval          # or: sh baselines/mulval/build.sh
CARGO_TARGET_DIR=target/bl-mulval cargo build --release -p bl-mulval
B=target/bl-mulval/release/bl-mulval

$B export  inputs/worked_example_i.json -o we_i.P        # MulVAL input facts (stdout without -o)
$B compare inputs/worked_example_i.json                  # both goal sets and the verdict
$B gen --sizes 4,8,16,32,64,128,256 --seed 1             # generated networks -> results/bl_mulval/nets/
$B bench --reps 3                                        # all networks -> results/bl_mulval/*.csv
```

`bench` takes `--only SUBSTRING` to run a subset and `--ladder-max-hosts N` (default 300) to bound
the full-ladder cross-check; `compare` takes `--reps K` and `--ladder-max-hosts N` (default: always). Docker objects are named with the prefix
`ospfag-mulval`: image `ospfag-mulval:1`, run container `ospfag-mulval-run` (started once per
command and removed at the end).

## Versions

All pinned in the Dockerfile; the image records them in `/opt/ospfag/VERSIONS`
(`docker run --rm --name ospfag-mulval-versions ospfag-mulval:1`). Downloaded 2026-11-29.

| Component | Version | Source | Pin |
|---|---|---|---|
| Base image | Ubuntu 22.04 | Docker Hub `ubuntu:22.04` | `sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb` |
| XSB Prolog | 3.8.0 ("Three-Buck Chuck", patch date 2017-10-23) | official source release, `https://sourceforge.net/projects/xsb/files/xsb/3.8%20%28Three-Buck%20Chuck%29/XSB38.tar.gz/download` | SHA-256 `7cbcc8a178bf386cf0a5c950d9e3977edcbc787fd02f5296f00084c45bbfc1fc` (checked in the build) |
| MulVAL | risksense/mulval master (last commit 2015-12-18, "Merge pull request #7 ... firewallIntegration") | `https://github.com/risksense/mulval.git` | commit `07d279ff03ab86fc14442e56a7e5c045f47a7bbc` |
| Compilers (build stage only) | gcc-9/g++-9 9.5.0-1ubuntu1~22.04.1, bison 3.8.2, flex 2.6.4, make 4.3, default-jdk-headless 2:1.11-72build2 (OpenJDK 11) | Ubuntu 22.04 archive | versions as installed, recorded in `VERSIONS` |
| Java runtime | default-jre-headless 2:1.11-72build2 (OpenJDK 11.0.33) | Ubuntu 22.04 archive | as installed |

Image `ospfag-mulval:1`: **123 MB** content size, **475 MB** on disk (`docker images`;
`docker image inspect` reports 122,721,104 bytes). Two stages: compilers and the JDK stay in the build
stage; the runtime stage has XSB (44 MB), MulVAL (5 MB) and a headless JRE.

XSB 3.8.0 was chosen because it is the last 3.x release, the line MulVAL was developed and published
against (MulVAL's own Dockerfile used XSB 3.6.0); later XSB releases (4.0, 5.0, 5.1) were not tried.

**Build-recipe changes (no MulVAL source file is changed).** MulVAL's C++ attack-graph builder
(2015) does not build with Ubuntu 22.04's default GCC 11: GCC 11 rejects `fa > 0` on a pointer
(`attack_graph.cpp:1197`), C++17's `std::data` clashes with the global `data`, and GCC 10+ defaults to
`-fno-common`, which breaks the `mylval` symbol shared by the lexer and the parser. The Dockerfile
therefore edits only `src/attack_graph/Makefile` with `sed`: `g++` -> `g++-9`, `gcc` -> `gcc-9`, and
`mv graphit.tab.h y.tab.cpp.h` -> `cp ...` (Bison 3.8's `graphit.tab.c` includes `graphit.tab.h`).
The build ends with a self-test on MulVAL's own 3-host example from the papers
(`testcases/3host/input.P`), which must derive `execCode(workStation,root)`; it also precompiles
MulVAL's Prolog libraries to `.xwam` once, so timed runs do not include that.

**Data manifest.** `BUILD_PLAN.md` asks for every download to be listed in `data/MANIFEST.md`.
This agent may not write there; the two downloads to add are the XSB tarball and the MulVAL commit
above (date 2026-11-29, URLs and SHA-256/commit as in the table).

## Mapping: our network to MulVAL facts

Reachability is **not** re-modelled in MulVAL. The exporter takes it from our own model, so routing,
ACLs and stateful filters are applied identically and the comparison isolates the attack logic.

| Our model | MulVAL fact |
|---|---|
| attacker start host `A` | `attackerLocated('A').` |
| goal host `G` | `attackGoal(execCode('G', _)).` |
| service `s` on host `H` (vulnerable or not) | `networkServiceInfo('H', 's', tcp, PORT(s), root).` |
| vulnerability `V` on service `s` of `H` | `vulExists('H', 'V', 's').` and `vulProperty('V', remoteExploit, privEscalation).` |
| two-direction reach from subnet of `H1` to subnet of `H2` on `s` | `hacl('H1', 'H2', tcp, PORT(s)).` for every `H1 != H2` and every service `s` that `H2` runs |

* Ports are our service catalogue (`http` 80, `db` 5432, `login` 23, `ssh` 22, `smb` 445).
* Reach between different subnets is `ospfag::predict::predict(net, [])`, field `reach[*].ok`
  (forward and return both pass). `predict` leaves out same-subnet pairs, so those are asked with
  `Analyzer::predict_group(s, Dst::Sn(s), svc)`, the function `predict` itself calls.
* Every host is a possible source, including hosts with no vulnerable service (the start host, and
  hosts that are only ever sources). Only services a host runs get `hacl` towards it; `hacl` to a port
  nothing listens on cannot take part in any MulVAL rule that our facts can trigger.
* The vulnerability probability is dropped: MulVAL derives reachability of a goal, not a cost. We
  compare the sets of goals reached, not the costs.
* MulVAL's standard rule file (`kb/interaction_rules.P`) and options are used unchanged. The rules
  that fire on these facts are "direct network access" (`attackerLocated` + `hacl`), "multi-hop
  access" (`execCode` + `hacl`; `advances` is always true without `-tr`), and "remote exploit of a
  server program" (`vulExists` + `networkServiceInfo` + `netAccess`).

Our C0 rules and MulVAL's rules then say the same thing: a host with a vulnerable service is
compromised if some compromised host (or the start host) has two-direction reach to it on that
service. Ours is subnet-level (`foot(subnet)` from any compromised host in it, `hit(subnet, service)`),
MulVAL's is host-level; because reach depends only on the two subnets, the two are equivalent.

### What our model has that MulVAL does not (not used at C0)

| Our model | MulVAL | At C0 |
|---|---|---|
| Routers as attack targets (`ctrl`, management access, weak passwords) | No routers; network devices are not principals | Not used: no router is controllable at C0 |
| Routing lies, re-routes, link failures (C2, C3, F1) and their effect on reach | `hacl` is a fixed input; no routing | Not used: routing is fixed at C0 |
| Cleartext sessions and password sniffing on routers on the path (`onpath`, `cred`, log-in) | Has `hasAccount`/`logInService`, no on-path sniffing | Not used: `cred` facts only come from sniffing, which needs a controlled router (C1+) |
| Costs and brackets (sum and max semantics, `lb`/`ub`) | Optional CVSS/probability add-ons; not used here | Compared as reached / not reached |
| Two-direction reach with stateful filters, computed from OSPF routes | Takes `hacl` as given | Exported from our model, so identical by construction |

## Results

`bl-mulval summary` writes `results/bl_mulval/summary.md` from the CSV files; that file (not the tables below, which record this run) is what the project report includes.

The tables below record an earlier run: `bl-mulval bench --reps 3`, 2026-11-29 (binary built 04:51 from the
`ospfag` sources of that time), on a machine shared with other jobs. The final run
(`bl-mulval bench --reps 3 --ladder-max-hosts 300`, 2026-11-29 18:17 to 18:27 UTC, with no other experiment
or lab run active and on mains power; `results/final_logs/steps.txt`) gave the same comparison (62 of 62
networks identical, 134 of 278 goals reached by both) and its times are in `results/bl_mulval/summary.md`:
on the generated networks MulVAL took 123 to 294 times as long as our C0 build (0.27 s to 73 s against
0.9 ms to 0.6 s). Full data: `results/bl_mulval/compare.csv` (one row per network: both goal sets, both
compromised-host sets, graph size, verdict, cause), `results/bl_mulval/timing.csv`, and the
per-network log `results/bl_mulval/bench_log.txt` (every individual run time).

### Comparison: goal sets agree on every network

62 networks: the two worked examples (`inputs/worked_example_i.json`, `_ii.json`), all 40 golden
`rand*` and all 11 golden `ent*` networks in `tests/golden/nets/`, `inputs/ent_s1_a8.json` and
`inputs/pilot.json`, and 7 generated networks (`ospfag generate --seed 1 --access N` for
N = 4, 8, ..., 256, in `results/bl_mulval/nets/`).

"Goals" compares the network's goal hosts reached at C0 (ours: `levels.C0[goal] != null`; MulVAL:
an `execCode(goal, _)` vertex in the attack graph). "Compromisable hosts" is the stronger check: every
host except the start host, ours `exec` with a finite value at C0, MulVAL's second run with every host
as a goal.

| Set | Networks | Hosts | Goals (total) | Goals reached at C0, ours / MulVAL | Goal sets identical | Compromisable-host sets identical |
|---|---|---|---|---|---|---|
| worked examples | 2 | 4 | 2 | 0 / 0 | 2/2 | 2/2 |
| golden `rand*` | 40 | 2-9 | 156 | 83 / 83 | 40/40 | 40/40 |
| golden `ent*` | 11 | 22-34 | 66 | 12 / 12 | 11/11 | 11/11 |
| `inputs/` (`ent_s1_a8`, `pilot`) | 2 | 34-46 | 12 | 10 / 10 | 2/2 | 2/2 |
| generated (`gen_s1_a004` ... `a256`) | 7 | 22-778 | 42 | 29 / 29 | 7/7 | 7/7 |
| **all** | **62** | 2-778 | 278 | 134 / 134 | **62/62** | **62/62** |

**Differences: none.** By category: our-model difference 0, MulVAL limitation 0, exporter bug 0.
The same result came out of an earlier full run with the previous `ospfag` engine (62/62 and 62/62).
The worked examples give the expected answer on both sides: D is not reachable at C0 (it needs the
router R1, C2), and MulVAL reports "No attack paths found" for D while its all-hosts run finds W, as
our C0 level does.

### Timing (BL2): MulVAL full regeneration vs our full build

MulVAL: wall clock of `graph_gen.sh input.P -l` inside the container (XSB reasoning, attack-graph
construction, CSV and `AttackGraph.xml`). Ours: `Analyzer::new(net, "C0").build_seconds`. Median and
minimum of 3 runs each, same machine.

| Network | Routers | Hosts | hacl facts | MulVAL graph (vertices / arcs) | MulVAL, s (median; min) | of which XSB / Java, s | Ours C0 build, s (median; min) | MulVAL / ours | Ours full ladder C0..C3+F1, s |
|---|---|---|---|---|---|---|---|---|---|
| we_i | 3 | 4 | 4 | 0 / 0 | 0.212; 0.205 | 0.192 / 0 | 0.000307; 0.000205 | 690x | 0.004 |
| we_ii | 3 | 4 | 4 | 0 / 0 | 0.205; 0.196 | 0.181 / 0 | 0.000107; 0.000076 | 1900x | 0.001 |
| gen_s1_a004 | 11 | 22 | 555 | 457 / 631 | 1.062; 0.514 | 0.830 / 0.176 | 0.00120; 0.00113 | 890x | 0.016 |
| gen_s1_a008 | 17 | 34 | 1,263 | 615 / 858 | 0.566; 0.554 | 0.414 / 0.114 | 0.00118; 0.00111 | 480x | 0.080 |
| ent_s1_a8 | 17 | 34 | 1,263 | 420 / 576 | 0.605; 0.580 | 0.444 / 0.120 | 0.00226; 0.00196 | 270x | 0.062 |
| pilot | 22 | 46 | 2,259 | 1,278 / 1,824 | 0.827; 0.801 | 0.643 / 0.161 | 0.00424; 0.00398 | 195x | 0.176 |
| gen_s1_a016 | 27 | 58 | 3,543 | 936 / 1,322 | 1.013; 0.968 | 0.837 / 0.126 | 0.00390; 0.00331 | 260x | 0.153 |
| gen_s1_a032 | 47 | 106 | 11,559 | 1,921 / 2,768 | 2.577; 2.495 | 2.366 / 0.174 | 0.0103; 0.0091 | 250x | 1.51 |
| gen_s1_a064 | 87 | 202 | 41,415 | 14,573 / 21,555 | 8.091; 8.084 | 7.616 / 0.273 | 0.0412; 0.0404 | 197x | 6.21 |
| gen_s1_a128 | 167 | 394 | 156,423 | 40,797 / 60,690 | 30.49; 28.64 | 29.50 / 0.45 | 0.173; 0.158 | 176x | skipped (255 s with the earlier engine) |
| gen_s1_a256 | 327 | 778 | 607,623 | 236,380 / 353,360 | 124.3; 106.1 | 118.4 / 1.4 | 1.28; 1.01 | 97x | skipped |

Small golden networks: `rand*` (2-9 hosts) MulVAL median 0.335 s (0.212-0.630), ours median
0.000097 s; `ent*` (22-34 hosts) MulVAL median 0.333 s (0.306-0.628), ours median 0.00043 s.

Reading the numbers:

* MulVAL has a floor of about 0.2-0.4 s per regeneration (two XSB start-ups plus a JVM when there is
  a graph), so on small networks the ratio is in the hundreds to thousands mostly because of
  start-up.
* Above that, MulVAL's time grows with the number of `hacl` facts (about 0.2 ms per fact from
  `a032` to `a256`). `hacl` is host-to-host, so it grows with the square of the host count (x3.3 to
  x3.9 per doubling of the network here); XSB reasoning is 94-97% of the time from `a064` up.
  Our build works on subnet groups; it grows x2.6 to x7.4 per doubling from `a008` up and takes
  1.3 s at 778 hosts. MulVAL is 176-250x slower from 106 to 394 hosts and about 100x slower at
  778 hosts, where our build grows fastest.
* MulVAL is given reachability for free: the `hacl` facts are computed by our model before MulVAL
  starts. That cost is not in the MulVAL column (our own build includes it). For the record, the
  exporter needed 0.11 s (`a032`), 1.4 s (`a128`) and 7.4 s (`a256`), almost all in `predict`
  asking every subnet pair and service; see `export_s` in `timing.csv`.
* A MulVAL user would rerun this full regeneration for every routing scenario our ladder explores
  (`ladder` tries every routing lie and link failure incrementally; its full C0..C3+F1 time is in
  the last column).
* Variance is large on the biggest network (MulVAL runs 106, 124 and 181 s) because other agents'
  jobs were running on the same machine.
* An earlier full run, with the `ospfag` engine as it was before the main session's change to
  `engine.rs`/`reach.rs` at 04:51, measured our C0 build at 0.69 s (`a128`) and 18.9-22.7 s (`a256`)
  and MulVAL at 32.5 s and 139.7 s; the current engine is 4x and 16x faster on those two networks.

## Limitations

* **Only C0 is compared.** MulVAL has no routers and no routing, so C1 (router takeover, sniffing),
  C2 (re-routes), C3 (routing lies) and F1 (link failures) have no MulVAL counterpart. A MulVAL user
  would have to re-derive `hacl` and re-run MulVAL for every routing scenario; that full
  regeneration is what the BL2 timing measures.
* **Reach is given to MulVAL, not checked.** `hacl` comes from our model, so this baseline validates
  the attack logic (rules, multi-step chaining, goals), not our routing and filter semantics. Reach is
  cross-checked separately by BL3 (Batfish) and the lab.
* **Reached or not, no costs.** MulVAL's standard rules derive reachability only; our cost brackets
  (`lb`, `ub`, plain sum) are not compared. MulVAL's probability/CVSS add-ons were not used.
* **The attack graph holds only derivations towards goals.** To compare every host, not only the
  goals, `compare`/`bench` run MulVAL a second time with every host except the start host as a goal
  (`*_all` runs). This second run is not timed.
* **"No attack paths found" exits 1.** `graph_gen.sh` exits 1 and writes an empty graph when no goal
  is derivable. The runner accepts exit 1 as an empty goal set only when `graph_gen.log` says
  `No attack paths found.`; any other failure stops the run.
* **Start host as a goal.** Our model gives the start host `exec` at cost 0; MulVAL's
  `attackerLocated` does not imply `execCode`. The runner would label such a difference as an
  our-model difference, and the host is left out of the compromised-host sets. It did not occur: no
  network lists its start host as a goal.
* **Large networks: ladder skipped.** `bench` skips the full ladder above 300 hosts
  (`--ladder-max-hosts`; it took 255 s on `gen_s1_a128` with the earlier engine). The C0 goals then come from
  `Analyzer::new(net, "C0").goal_results()`, which is exactly what `ladder()` computes for its C0
  level. Where the ladder ran (60 networks), `levels.C0`, `first_level == "C0"` and the C0 analyzer
  gave the same goal set every time (the runner stops otherwise).
* **Timing environment.** Same machine for both: Intel Core i5-13420H (8 cores, 12 threads),
  Windows 11, Docker Desktop. MulVAL runs in the Linux VM, our analyzer natively on Windows. Other
  agents' jobs (a Batfish container, cargo builds, the FRR lab) were running at the same time, so
  small-network times vary by up to about 2x between runs; the tables give the median and the
  minimum of 3 runs. MulVAL's time is measured inside the container (`date +%s%N` around
  `graph_gen.sh`), so container start and `docker exec` are excluded; it includes two XSB start-ups
  (graph_gen.sh calls XSB once to list the goals, once to run), loading the facts twice, and one JVM
  start for `AttackGraph.xml`. Ours is `Analyzer::build_seconds` (the library's own timer: routing,
  reach, rules and solve; reading the JSON is excluded).
* **Versions moved under us.** `crates/ospfag` was being extended by the main session while this
  baseline was built; the numbers come from the `ospfag` sources at the time of the final
  `cargo build` (2026-11-29). Adding the crate also added a `bl-mulval` entry to the workspace
  `Cargo.lock` (cargo does this; no other file outside this crate and `baselines/mulval/` was written,
  apart from `results/bl_mulval/`).
* **Ground host-pair `hacl`.** The exporter writes one `hacl` fact per (source host, destination
  host, service), the form MulVAL's own scanner adapters produce. MulVAL also accepts variables in
  `hacl` (`hacl(H, _, _, _)`), which can shrink inputs where reach is uniform, but reach here differs
  by subnet pair and service, so a smaller encoding would need non-standard rules (for example a
  subnet predicate). MulVAL's times above are for the standard encoding and rules.
* **Not tried:** XSB 4.x/5.x, MulVAL forks other than risksense/mulval, MulVAL's `-tr`/`-p`
  trimming options (the README says `-p` must not be used in production).
