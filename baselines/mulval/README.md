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

**Downloads.** The XSB tarball and the MulVAL commit are listed with their pins in `data/TOOLS.md`.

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

Final run: `bl-mulval bench --reps 3 --ladder-max-hosts 300` on 2026-11-30, alone on the machine, on
mains power, with the CPU at full speed (`results/final_logs/steps.txt`). `bl-mulval summary` writes
`results/bl_mulval/summary.md` from the CSV files, and the project report includes it. Full data:
`results/bl_mulval/compare.csv` (one row per network: both goal sets, both compromised-host sets,
graph size, verdict, cause), `results/bl_mulval/timing.csv`, and `results/bl_mulval/bench_log.txt`
(every single run time).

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
Earlier runs gave the same result.
The worked examples give the expected answer on both sides: D is not reachable at C0 (it needs the
router R1, C2), and MulVAL reports "No attack paths found" for D while its all-hosts run finds W, as
our C0 level does.

### Timing (BL2): MulVAL's full run against our full build

MulVAL: the time of `graph_gen.sh input.P -l` (XSB reasoning, the attack graph and its output files),
timed on the host with a monotonic clock minus the cost of an empty `docker exec`. Ours:
`Analyzer::new(net, "C0").build_seconds` (routing, reach, rules and the solve). Minimum of 3 runs
each, on the same machine; see Limitations for how the times were taken.

| Network | Routers | Hosts | hacl facts | MulVAL (s) | Ours, C0 build (s) | MulVAL / ours |
|---|---|---|---|---|---|---|
| gen_s1_a004 | 11 | 22 | 555 | 0.267 | 0.00158 | 169x |
| gen_s1_a008 | 17 | 34 | 1263 | 0.357 | 0.00264 | 135x |
| gen_s1_a016 | 27 | 58 | 3543 | 0.597 | 0.00709 | 84x |
| gen_s1_a032 | 47 | 106 | 11559 | 1.459 | 0.00557 | 262x |
| gen_s1_a064 | 87 | 202 | 41415 | 4.655 | 0.08049 | 58x |
| gen_s1_a128 | 167 | 394 | 156423 | 17.452 | 0.30037 | 58x |
| gen_s1_a256 | 327 | 778 | 607623 | 69.995 | 1.85554 | 38x |

On the 55 smaller networks (worked examples, golden and inputs/), MulVAL takes a median 0.18 s, mostly the fixed cost of starting XSB and Java. Every repeat is in `bench_log.txt`; the conditions of the final run (power, other jobs) are in `results/final_logs/steps.txt`.

What the numbers show:

* MulVAL has a fixed cost of about 0.2 to 0.4 s per run (two XSB start-ups, and a Java start when
  there is a graph), so on small networks most of the gap is start-up time.
* On larger networks MulVAL's time grows with the number of host-to-host reach facts (`hacl`), which
  grows with the square of the number of hosts. Our build works on groups of subnets instead.
* MulVAL gets reachability for free: the `hacl` facts come from our model before MulVAL starts, and
  that time is not in the MulVAL column (our build includes it). The exporter's own time is
  `export_s` in `results/bl_mulval/timing.csv`.
* A MulVAL user would have to run this full regeneration again for every routing scenario that our
  ladder tries incrementally.
* Our build times here are measured inside the benchmark process, between MulVAL runs, where they
  came out up to about 3 times slower than the same build measured alone (0.080 s against 0.028 s at
  87 routers). The ratios above therefore understate the gap; our build times measured alone are in
  the scaling experiment (`results/scaling/`).

## Limitations

* **Only C0 is compared.** MulVAL has no routers and no routing, so C1 (router takeover, sniffing),
  C2 (re-routes), C3 (routing lies) and F1 (link failures) have no MulVAL counterpart. A MulVAL user
  would have to re-derive `hacl` and re-run MulVAL for every routing scenario; that full
  regeneration is what the BL2 timing measures.
* **Reach is given to MulVAL, not checked.** `hacl` comes from our model, so this baseline validates
  the attack logic (rules, multi-step chaining, goals), not our routing and filter semantics. Reach is
  cross-checked separately by BL5 (Batfish) and the lab.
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
  Windows 11, Docker Desktop. MulVAL runs in the Linux VM, our analyzer natively on Windows. The final
  timing run was made alone on the machine, on mains power, with the CPU at full speed; the tables
  give the minimum of 3 runs. MulVAL's time is measured on the host with a monotonic clock around the `docker exec` that runs
  `graph_gen.sh`, minus the median time of an empty `docker exec` (measured at the start and written
  in `bench_log.txt`). The container's own clock is not used for it: it is the wall clock, which jumps
  when Docker's VM syncs its time (backwards by up to a second, and a few percent fast over long runs;
  an earlier timing run had two negative times and was redone). The container's timers give only the
  split into XSB, Java and the rest, which is therefore approximate. MulVAL's time includes two XSB start-ups
  (graph_gen.sh calls XSB once to list the goals, once to run), loading the facts twice, and one JVM
  start for `AttackGraph.xml`. Ours is `Analyzer::build_seconds` (the library's own timer: routing,
  reach, rules and solve; reading the JSON is excluded).
* **Ground host-pair `hacl`.** The exporter writes one `hacl` fact per (source host, destination
  host, service), the form MulVAL's own scanner adapters produce. MulVAL also accepts variables in
  `hacl` (`hacl(H, _, _, _)`), which can shrink inputs where reach is uniform, but reach here differs
  by subnet pair and service, so a smaller encoding would need non-standard rules (for example a
  subnet predicate). MulVAL's times above are for the standard encoding and rules.
* **Not tried:** XSB 4.x/5.x, MulVAL forks other than risksense/mulval, MulVAL's `-tr`/`-p`
  trimming options (the README says `-p` must not be used in production).
