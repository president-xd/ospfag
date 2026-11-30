# BL8: DNA (Differential Network Analysis, NSDI 2022)

DNA (Zhang, Gember-Jacobson, Zuo, Huang, Liu, Li, "Differential Network Analysis", USENIX NSDI 2022)
is an incremental network verifier: Batfish (v2019.11.20) parses the configurations, a
Differential Dataflow program written in DDlog (`projects/dp-generator/routing.dl`, OSPF and BGP)
turns configuration changes into forwarding-table changes, and an incremental data-plane checker
(a modified APKeep) turns those into changes of edge-to-edge reachability. The authors' prototype is
public (`https://github.com/XJTU-NetVerify/dna`, one commit, 6dc8c7f, MIT licence). It has no
attacker: no router take-over, no lies, no attack costs. BL8 asks how its incremental forwarding
tables after a link failure compare with ours, and how its update times compare with our what-if.

## Files

| File | What it is |
|---|---|
| `Dockerfile` | The image `ospfag-dna:1`: Ubuntu 22.04 (pinned by digest), OpenJDK 11, Maven, FlatBuffers 2.0.0 built from source, Rust 1.65.0, the DDlog v1.2.3 release, DNA at commit 6dc8c7f, built as its README says plus the five points below |
| `routing_ddlog.Cargo.lock` | The crate versions of DNA's generated Rust program (see "Building it" below) |
| `Bl8.java` | The driver: DNA's own single link failure experiment (`org.ants.exp.EvalLinkFailure`, NSDI 2022 Fig. 13), with each failure restored in its own transaction, every forwarding-table change and every time written out |
| `run_bl8.sh` | Runs inside the image: compiles `Bl8.java` against DNA's jar, then runs it once per network (own JVM, 1,800 s limit each) |
| `areas_vs_lab.py` | Checks DNA's differing routes on the 16-access multi-area network against the routes the lab's real FRRouting and BIRD routers installed |
| `build_log*.txt`, `fix_logs/` | The image build logs, including the failed attempts below |

The comparison is `bl-batfish dna` (`crates/bl-batfish/src/dna.rs`); results in `results/bl8/`.

## Building it

```powershell
docker build -t ospfag-dna:1 baselines\dna
```

DNA's README asks for DDlog v1.2.3 (December 2021) and says it was tested on Linux. Building it
today needed five things on top of its README, each found by a failed build. The first build's log
was overwritten and is not kept; the others are `build_log_attempt2_quote.txt`,
`build_log_attempt3_serde_derive.txt` and `fix_logs/` (builds in a container of the image's earlier
layers, numbered in order; an empty log is a quiet Maven build that worked):

1. **The FlatBuffers compiler.** `ddlog -j` (the Java API) calls `flatc`, which the DDlog release does
   not ship (first build: `flatc` not found). The version must be **2.0.0**: DDlog 1.2.3's generated
   `Cargo.toml` says the flatbuffers crate "must be in sync with the flatc compiler" at 2.0.0, and DNA's
   committed Java files were made by FlatBuffers 2.0.0 (`FLATBUFFERS_2_0_0`). A first try with 1.11.0
   generated Rust code for the old API (`fix_logs/6_flatbuffers_api.log`). It is built from the v2.0.0
   source tarball, checked by SHA-256.
2. **A Rust of that time.** Rust 1.65.0 (November 2022), installed with rustup.
3. **Crate versions that fit Rust 1.65.** The generated Rust project has no `Cargo.lock`, so a plain
   build takes today's versions, which need a newer compiler (`quote 1.0.47` needs 1.71). The lock
   file `routing_ddlog.Cargo.lock` was made in a container: Cargo 1.84's resolver with
   `CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback` and the 1.65 compiler picked, for each crate,
   the newest version that declares support for 1.65; then, one failed build at a time, with
   `cargo update -p NAME --precise VERSION`: `serde_json` 1.0.140 and `serde` 1.0.219 (`serde
   1.0.229` pins `serde_derive 1.0.229`, which needs 1.71), `unicode-width` 0.1.13 (0.1.14 declares no
   compiler but uses a function stable from 1.66), `triomphe` 0.1.8 (0.1.12 uses functions from 1.76)
   and `flatbuffers` 2.0.0 (item 1). The image copies it in and builds with `--locked`.
4. **javafx.util.Pair.** DNA's Java code (6 files) uses `javafx.util.Pair`, which came with Oracle's
   JDK 8 but is in no OpenJDK (`fix_logs/8_javafx_pair.log`). The same class from OpenJFX's
   `javafx-base` 11.0.2 is added to DNA's parent `pom.xml` (three lines, the only change to DNA's
   sources); DNA is then built with OpenJDK 11.
5. **Hashes.** The Ubuntu base image is pinned by digest, the DDlog release and the FlatBuffers source
   by SHA-256, DNA by its commit.

The same steps in that container then built DNA, and `Bl8.java` ran on the worked example: 3 router
links failed and restored, all 14 routes after init and all 42 after the failures equal to ours.

## Running it

```powershell
.\target\release\bl-batfish.exe dna
```

`bl-batfish dna` takes the same corpus as BL5 (the worked examples, the saved test networks and the
generated company networks with 16, 32 and 64 access routers, single area and several areas),
writes each network's Batfish snapshot (`results/bl_batfish/snapshots/NAME/base`), runs
`run_bl8.sh` in one container, and then compares:

- **Routes.** DNA's forwarding table after init, and after each failure (the base table plus the
  changes DNA reports), against our routes for the same failure (`ospfag::predict`), with the BL5
  route check: for every router and every prefix of another router (its loopback and its subnets),
  the set of next-hop routers. Links from a host to its router are failed by DNA too (they are in its
  topology) but are not compared.
- **Restore.** After each failure DNA restores the link in a second transaction; its tables must then
  equal the base tables.
- **Time.** DNA's two stages per failure (forwarding tables, then the property check) against our
  incremental what-if of the same failure at level C1 (apply, all goal costs, undo; median of 5) and
  a fresh prediction of routing and reach.

## Results

`bl-batfish dna` writes `results/bl8/summary.md` (one row per network: routes after init and after
the failures, restores, DNA's two stages, our what-if and fresh prediction), `times.csv` (per
failure) and `run_log.txt`; DNA's logs are in `results/bl8/logs/`. Its raw output (`raw/`, about
60 MB) and the list of disagreeing routes (`compare.csv`, about 11 MB) are not kept in git; the same
command makes them again.

- DNA ran on all 69 networks of the corpus, 1,465 single link failures between routers, each
  restored; every restore gave back the base tables.
- On every single-area network DNA's forwarding tables equal our routes, after init and after every
  failure.
- On the three multi-area networks (16, 32 and 64 access routers) some routes differ: 998 of 60,012
  routes after init and 142,248 of 8,156,561 after the failures over the whole corpus are all on
  these three networks. `areas_vs_lab.py` compares the differing subnet routes of the 16-access one
  with the routes the real FRRouting and BIRD routers of the lab installed: on all 19, on both
  implementations, the real routers agree with our model and not with DNA
  (`results/bl8/areas_vs_lab.csv`). What in DNA's OSPF model or its 2019 Batfish parser causes this
  was not found.
- Times: DNA's update per failure (forwarding tables, then its check) against our incremental
  what-if of the same failure; see `results/bl8/summary.md` for the medians per network and the
  ratio over all failures. The two do different work (DNA: forwarding tables and edge-to-edge
  reachability from parsed configurations; ours: OSPF routes, flow reach and attack costs from our
  model); both are incremental.
