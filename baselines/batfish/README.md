# BL5: Batfish baseline

Batfish is an independent configuration analyzer used in industry. BL5 checks our model's routing
and two-direction reachability against it on the same networks. It runs on each base network and
after link failures, cost changes, withdrawals and prefix lies. It covers routing and filtering:
routes, `reach`, `mgmt`, and under a prefix lie who answers (`hijack`).

- Rust driver: `crates/bl-batfish` (binary `bl-batfish`). It exports configs, runs Batfish,
  compares the answers and writes the reports.
- Adapter: `baselines/batfish/bf_adapter.py`. It runs inside the container and uses only
  pybatfish, Batfish's own client. It asks the questions and dumps the raw answers as JSON. It
  makes no comparisons.
- Results: `results/bl_batfish/`
  - `compare.csv`: one row per check.
  - `summary.md`: agreement table, Batfish conversion checks, differences and their causes.
  - `timing.csv`: Batfish time per snapshot.
  - `snapshots/`, `jobs/`, `raw/`, `logs/`: the exported configs, the job files, Batfish's raw
    answers and the adapter logs.
  - `nets/`: the generated networks.

## Setup and versions

| Item | Value |
|---|---|
| Image | `batfish/allinone:2026.08.27.3685`, pinned by digest `sha256:54cb0ed94fd9a3c1ca0985f73e5be479e955cee9b9f6a6799b66be3364fd8e5c` (this was `latest` on 2026-11-29) |
| Image size | 622,600,285 bytes compressed (Docker Hub `full_size`); 2.24 GB on disk |
| Downloaded | 2026-11-29, `docker pull batfish/allinone:2026.08.27.3685@sha256:54cb0ed9…` from Docker Hub (registry-1.docker.io) |
| Inside | Batfish allinone 2026.08.27.3685 (Java, started by `/wrapper.sh` with `-XX:MaxRAMPercentage=80`), pybatfish 2026.8.27.3685, Python 3.14.4 |
| Container | `ospfag-batfish`. `results/bl_batfish` is mounted at `/work` (read-write) and `baselines/batfish` at `/adapter` (read-only). No ports are published. |

Nothing is installed on the host. To run:

```
docker pull batfish/allinone@sha256:54cb0ed94fd9a3c1ca0985f73e5be479e955cee9b9f6a6799b66be3364fd8e5c
CARGO_TARGET_DIR=target/bl-batfish cargo build --release -p bl-batfish
target/bl-batfish/release/bl-batfish run                 # whole corpus (~65 min); starts and removes the container
target/bl-batfish/release/bl-batfish run --only worked_example_ii --no-golden --sizes "" --keep
target/bl-batfish/release/bl-batfish run --from-raw      # compare and report again from raw/*.json, no Docker
target/bl-batfish/release/bl-batfish export inputs/worked_example_ii.json --out DIR --change "cost R1 R3 1"
```

`run` starts the container if it is not running, then waits until pybatfish can connect. For each
network it writes a job, runs `docker exec ospfag-batfish python3 /adapter/bf_adapter.py JOB OUT`,
and compares. It removes the container at the end unless `--keep` is given.

## Result (final run, 2026-11-29 and 30)

- 69 networks in the corpus. The 3 with several OSPF areas could not be compared because Batfish's own
  OSPF computation does not converge on them (see "Several OSPF areas" below). The other 66 networks
  and 452 snapshots: 66 base, 126 link failures, 130 cost changes, 66 withdrawals and
  64 prefix lies (on 62 networks; each worked example has two; in the other 4 networks every
  subnet hangs off the router picked as the liar, so it has no other subnet to lie about).
- Agreement: routes 292,055/292,055 (including the lie halves); reach `ok` 486,810/486,810; `fwd`
  486,810/486,810; `ret` 464,789/464,789 (where computed: only for flows that reach their
  destination); mgmt 40,316/40,316; hijack (who answers under a prefix lie) 2,360/2,360. There are
  no differences.
- 11,797 checks have a different predicted value after a change than in the base network, and
  Batfish agrees on all of them. So the comparison does see changes.
- Every config parses. The only warning is the ignored `maximum-paths 32`. Every OSPF session is
  ESTABLISHED. 20,642 traceroute questions, none of them reached `maxTraces`.
- An earlier full run had 20 differences, all caused by Batfish's default `maxTraces` (see
  Questions below).
- Totals: Batfish 4,662 s (1.30 h) for all 452 snapshots; our `predict` 8.4 s in that run, about 560 times
  less. With the final code (exact costs), replayed from the saved answers (`run --from-raw`) on 2026-11-30 with
  the CPU at full speed, our `predict` took 2.4 s for the same snapshots, and every check still agrees.
  The whole run took 86 minutes (2026-11-29 22:45 to 2026-11-30 00:11 UTC), alone on the machine and
  on mains power (`results/final_logs/steps.txt`).

Median per snapshot:

| Routers / subnets | Snapshots | Init (parse or fork) | Data plane + routes | Reach | Questions | Flows | Our predict |
|---|---|---|---|---|---|---|---|
| 2-6 / 2-5 | 291 | 0.46 s | 0.29 s | 3.1 s | 20 | 60 | 0.0004 s |
| 11 / 8 | 105 | 0.65 s | 0.30 s | 7.4 s | 45 | 320 | 0.0012 s |
| 17 / 12 | 14 | 1.03 s | 0.54 s | 11.6 s | 68 | 750 | 0.0028 s |
| 27 / 20 | 14 | 1.69 s | 0.60 s | 22.0 s | 110 | 2,090 | 0.019 s |
| 47 / 36 | 14 | 2.92 s | 1.50 s | 42.9 s | 197 | 6,912 | 0.1 s |
| 87 / 68 | 14 | 4.91 s | 3.60 s | 96.5 s | 363 | 24,344 | 0.43 s |

## Mapping decisions (exporter: `crates/bl-batfish/src/export.rs`)

**Names.** A Batfish node is the router id in lower case (`R1` becomes `r1`; Batfish lower-cases
hostnames anyway). Each subnet gets one Batfish host, `host-<subnet>`. Our model reasons per
subnet, so one representative host per subnet is enough.

**Addresses.** Addresses are fixed per network, so every change keeps them.
- Link prefix (/29): `link.a` gets network+1 and `link.b` gets network+2. For example, on
  10.255.12.0/29 between R1 and R2, R1 is .1 and R2 is .2.
- Subnet prefix: the router gets the last usable address (.254 in a /24). The host gets
  network+10 (network+1 for prefixes smaller than /28), with the router as its gateway.
- `Loopback0` /32 is the router-id and the management address. It comes from the first
  172.16-31.0.0/16 block that overlaps no prefix of the network. The i-th router in id order gets
  base+i+1.
- A missing prefix (`""`) is allocated deterministically, in file order. Many golden networks
  (`predict_*`, `rand*`, small `trace_*`) have none.
  - A link gets the first free /29 at or after 10.255.0.0.
  - A subnet gets the first free /24 at or after 10.0.0.0.
  - Given prefixes are never moved.
- The exporter refuses overlapping given prefixes and withdrawn links.

**OSPF.**
- `router ospf 1`, `router-id` = loopback, and one `network <addr> 0.0.0.0 area N` per interface
  address: N is the link's or the subnet's area, and the loopback (and the halves of a prefix lie) are
  in the router's home area, its lowest area. A single-area network has area 0 everywhere.
- Link interfaces use `ip ospf network point-to-point`. Each has `ip ospf cost` set to the
  router's own outgoing cost: `cost_ab` on a's interface and `cost_ba` on b's. This is how our SPF
  counts costs.
- LAN interfaces and the loopback are passive, with `ip ospf cost 1`. A stub's cost is added to
  every path to that stub, so it does not change next hops. Next hops to each of router t's
  prefixes therefore equal predict's `routes[u][t]`.
- `maximum-paths 32` is written so that a real IOS would not truncate ECMP (its default is 4).
  Batfish reports it as unsupported and ignores it. These are the only parse warnings, and the
  summary counts them separately. Batfish's own OSPF ECMP is not limited, and no route difference
  appeared.
- A link with `up: false` is exported as `shutdown`. No base network has one.
- **Withdrawal** (`withdraw A B`, A stops advertising the link): A's interface on the link becomes a
  passive interface. No adjacency forms on the link, so neither router's LSA lists it, which is the
  model's two-way check (RFC 2328 section 16.1). The link's /29 is still advertised as a stub, and
  link prefixes are not compared.
- **Prefix lie** (`prefix R S`): R gets `Loopback1` and `Loopback2`, one per half of S's prefix (one
  bit longer), each with `ip ospf network point-to-point` so the loopback is advertised with its
  mask, passive, cost 1. The half that holds S's host uses the host's own address, so traffic for
  the host that reaches R is accepted by R, as the model's liar answers for every address of S.
  R's filter gets `permit ip any <S prefix>` right after the OSPF line: the liar terminates the
  traffic, and the model applies no filter at R. R's replies are its own traffic, which its inbound
  ACL never sees, as in the model. Every other router filters both directions as usual.

**Zones to prefixes.** A subnet zone maps to the prefixes of its subnets. `INFRA` maps to every
link prefix plus every loopback: these are the addresses routers send from and are managed on.

**Filters.** Each router has one extended ACL, `OSPFAG-IN`, applied inbound on every link and LAN
interface. It contains, in order:

1. `permit ospf any any`. Batfish does not filter OSPF with ACLs; this line is for real IOS, and no
   data flow is protocol 89.
2. For each zone Z in the router's `mgmt_from`, and each prefix of Z:
   `permit tcp <Z prefix> host <own loopback> eq 2222`.
3. `deny tcp any host <own loopback> eq 2222`.
4. For each deny rule (router, src zone, dst zone, service), and each pair (src prefix, dst
   prefix): `deny ip <src> <dst>` when the service is `*`, or `deny tcp <src> <dst> eq <port>`.
5. `permit ip any any`.

Why this matches our filter semantics (`crates/ospfag/src/reach.rs`):

- **Forwarded traffic.** A router forwards a packet only after receiving it on one of its
  interfaces, so the packet is filtered once by that router's inbound ACL. The ACL is the same on
  every interface. This gives "a router's deny rules apply to traffic it forwards" at every router
  on the path: the source router (packet from the LAN), the transit routers and the destination
  router (packet from a link).
- **Replies** use source port = the service port and destination port = 49152 (the forward source
  port). A `tcp ... eq P` line matches destination ports only, so it never matches a reply. Only
  `deny ip` lines (the `*` rules, with zones swapped) apply to replies, which is the model's rule.
- **A router's own traffic** is not filtered by its own inbound ACLs, in IOS and in Batfish, as
  in the model. predict has no router-sourced entries, so this is not compared directly. It is
  used for management replies, which start at the managed router's loopback.
- **Traffic destined to the router (management).** Here IOS and our model differ unless the
  config handles it. IOS applies inbound ACLs to packets for the router itself, so the router's
  deny rules would apply. The model checks only `mgmt_from` at the managed router. The model is
  reproduced exactly instead of being skipped:
  - The management target is the loopback, which is in INFRA.
  - Lines 2 and 3 come before every deny rule, so they alone decide TCP 2222 to the router's own
    loopback.
  - Transit routers apply their normal rules (dst zone INFRA, service mgmt or `*`).
  - Replies leave the managed router unfiltered and are checked at the other routers with src
    zone INFRA.

  predict's `mgmt` entries (routers with a non-empty `mgmt_from`, from every subnet) are compared.

**Hosts.** Each host is a Batfish host file `hosts/host-<subnet>.json` with interface `eth0`, the
subnet prefix length and a gateway. Hosts have no filters. Flows start at the source host as host
traffic, so the source router's inbound ACL on its LAN interface applies. The destination host
accepts the flow, and the reply starts there.

## Questions and comparison (`crates/bl-batfish/src/compare.rs`)

**Routes.**
- Query: `routes(nodes=<all routers>)`, main RIB, OSPF rows only.
- Each next-hop IP is mapped to the router that owns that link address.
- For router u and every prefix of every other router t (t's loopback and t's subnets), Batfish's
  next-hop router set must equal predict's `routes[u][t]`. Both are `none` if t is unreachable.
- Routes to link /29 prefixes are not compared: our model has no such routes.

**Reach.**
- Query: `bidirectionalTraceroute` per (destination subnet, service), with headers
  `dstIps=<dst host>`, tcp, `srcPorts=49152` and `dstPorts=<port>`.
- `startLocation` is a list of source hosts (`host-a,host-b,...`). Batfish traces one flow per
  start location, using that host's address as the source, so one question covers many source
  subnets. Batfish follows every ECMP branch.
- **Batfish behaviour: default `maxTraces`.** If `maxTraces` is not given,
  `bidirectionalTraceroute` keeps at most 32 forward traces per question in total. It drops the
  rest without any warning, both whole flows and single ECMP branches. Plain `traceroute` has no
  such limit.
  - The first symptom: with `startLocation="/^host-/"`, every question on the 36- and 68-subnet
    networks returned exactly 32 sources.
  - Chunks of 30 sources fixed the missing flows but not the missing branches. The first full run
    still had 20 differences, all in `gen_a64_random_s2`: dc1 to inet, every service, in 4 of
    its 5 snapshots (listed in `results/bl_batfish/run1_differences_default_maxtraces.csv`).
  - In those, Batfish returned only the reply trace through C3, which denies INET to DC. It
    dropped the equal-cost trace through C1, which is accepted.
  - The same question gives both traces when the source is asked alone, or with `maxTraces` set
    (100, 1000 or 100000). Then 35 forward and 37 reverse traces come back instead of 32 and 30,
    and ok = 1, as in our model.
  - Cause category: Batfish behaviour, plus an adapter bug for not setting `maxTraces`.
  - The adapter now passes `maxTraces=100000` on every question and asks up to 100 sources per
    question. An answer that still reaches `maxTraces` is split in two and asked again.
  - `timing.csv` records `splits`, and `capped`: flows whose single-source answer reached the
    cap. `capped` must be 0.
- One source can produce several rows: Batfish groups forward traces by outcome, so for example
  one ECMP branch denied and one accepted gives two rows. The comparison merges all rows of a
  source. An early version used only the first row and showed a false difference (gen_a16_random,
  dmz to dc2 smb). That was a comparer bug, now fixed.
- `ok` = some forward trace is ACCEPTED and some reverse trace is ACCEPTED. It is compared with
  predict's `ok` for every (src, dst, service): 5 services, `mgmt` excluded.
- **Who accepts.** A trace counts as ACCEPTED only at the node where it should end: a forward trace
  at the destination host (or the managed router), a reverse trace at the source host. Without lies
  every ACCEPTED trace ends there. Under a prefix lie, traffic for S that R accepts is hijacked, not
  delivered, and the reply to a flow from S that R accepts never reaches the source. `ret` is judged
  on the replies of delivered flows only.
- **Hijack** (under `prefix R S`): for every entry that predict marks `hijacked_by: R` with a
  `hijack_ok` value (traffic towards S), `hijack_ok` is compared with "some forward trace ACCEPTED at R
  and its reverse trace ACCEPTED at the source".
- **Routes under a prefix lie**: for every router u other than R, Batfish's next hops for the half
  of S that holds the host must equal predict's `routes[u][R]`.
- `fwd` is also compared. `ret` is compared only where Batfish computed reverse traces, which it
  does only after a successful forward trace.
- This matches the model's "some unblocked path in each direction". IOS ACLs are stateless, so
  Batfish creates no sessions and the reverse traces do not depend on the forward path.

**Mgmt.** One `bidirectionalTraceroute` per router with a non-empty `mgmt_from`, to its loopback
on TCP 2222.

**Changes.**
- `fail A B`: `fork_snapshot(base, deactivate_interfaces=[both ends of the link])`, Batfish's
  failure snapshot.
- `cost A B N`: the configs are re-exported with A's interface cost set to N, as a new snapshot.
- `withdraw A B` and `prefix R S`: re-exported as described under OSPF above, as new snapshots.
- Each change is compared with `predict(net, ["<change>"])`.

**Causes.** A check that does not agree on `ok`, `fwd` or `ret` gets a cause: model difference,
Batfish behaviour, or exporter bug. A difference with no known cause is marked `UNEXPLAINED`.
`summary.md` lists every difference.

## Corpus

- **Worked examples**: `inputs/worked_example_i.json` and `inputs/worked_example_ii.json`. Each is
  checked after every single link failure and after `cost R1 R3 1`.
- **Golden networks**: `tests/golden/nets/*.json` with no `"stateful": true` router.
  - Networks with a stateful router are skipped. IOS extended ACLs are stateless, so they cannot
    express our stateful router: it passes replies only for flows that went through it. Batfish
    would need a different construct for that, such as a zone-based firewall or reflexive ACLs,
    which would make this a different comparison.
  - Files whose content is identical to an earlier file are skipped, for example
    `trace_C2_k` = `trace_C1_k`.
  - `summary.md` (Corpus notes) lists every skipped file and the reason.
- **Generated networks**: `ospfag::generate::enterprise` with 16, 32 and 64 access routers, which
  gives 27, 47 and 87 routers and 20, 36 and 68 subnets. ACL modes are `planted` (seed 1) and
  `random` (seed 2), and the `planted` network again with several OSPF areas (`--areas`, one area per
  distribution router). The networks are saved in `results/bl_batfish/nets/`.
- `tests/golden/nets/we_i.json` and `we_ii.json` differ in content from `inputs/`, so they are
  checked as separate networks with the default changes.
- **Default changes** per network: fail link 0, fail link n/2, `cost a b 1` on link n/3,
  `cost b a (cost_ba+30)` on link 2n/3, `withdraw a b` on link n/4, and `prefix R S` where R is end
  `a` of link n/5 and S the last subnet (in id order) that R does not serve. The worked examples
  also get `withdraw R1 R2`, `prefix R1 dc` and `prefix R1 office` (the lab's scenarios).

## Several OSPF areas

**The final corpus.** On all three multi-area networks (16, 32 and 64 access routers) Batfish fails
while computing the data plane of the base snapshot. The driver sees `DATAPLANING_FAIL` /
`REQUEUEFAILURE` (`logs/gen_a*_planted_s1_areas.log`); Batfish's server log names the cause:
`org.batfish.common.BdpOscillationException: OSPF did not converge after 100000 iterations`, thrown in
`IncrementalBdpEngine.initOspfInternalRoutes`. `oscillation_check.txt` has the error and stack of each
network, reproduced in a fresh container from the saved snapshots. So these networks are not compared.
The 16-access one was then run on real routers (`lab/README.md`, `inputs/lab/gen_a16_planted_s1_areas.json`):
FRRouting and BIRD both converge, with the base network and all six changes Batfish was to check, and
agree with the model in all 14 runs (93,142 checks, 0 differences). The network is valid OSPF; the
failure is in Batfish's own OSPF computation.

**A small run** (`bl-batfish run --sizes 4,8 --no-golden`, 2026-11-30 00:20 to 00:30 UTC, kept apart in
`small_sizes/`; the final run's files were set aside and restored unchanged): the worked examples and the
4- and 8-access networks, 8 networks.
- The single-area ones agree in every check.
- `gen_a4_planted_s1_areas` (11 routers, 3 areas) computes, but differs from the model in 87 checks
  over all 7 snapshots (routes 1,313/1,340, reach 1,900/1,960): Batfish passes no route of area 1
  into area 2 through the border routers (A1 has no route to office2 and A2's loopback), and reaches a
  border router over a costlier path. Real FRRouting and BIRD routers route as the model does on this
  network (6 lab runs, 0 differences; `lab/README.md`), so the difference is Batfish's.
- `gen_a8_planted_s1_areas`: the base snapshot computes, but after the failure of link A4 to D2 Batfish
  stops with the same `BdpOscillationException` (`oscillation_check.txt`).

**What this means for BL5.** Batfish is an outside check for single-area networks: there it agrees with
us in every check. For several areas, the outside check is the real-router lab (44 multi-area runs on
FRRouting, BIRD and mixed, 163,981 checks, 0 differences); Batfish's multi-area OSPF either differs from
both real implementations or does not converge on these networks.

## Timing (BL5)

`timing.csv` gives, per snapshot:
- `batfish_init_s`: upload and parse (`init_snapshot`), or `fork_snapshot` for failures.
- `batfish_routes_dataplane_s`: the first data-plane question (`routes`). It includes computing the
  data plane.
- `batfish_reach_s`: all bidirectional-traceroute questions of the snapshot.
- `questions` (bidirectionalTraceroute calls actually made, splits included), `splits`, `capped`,
  `flows` and `traces`.
- `ours_predict_s`: our `predict` on the same snapshot.

Batfish times are measured in the adapter with `time.perf_counter()` around each pybatfish call.
They include pybatfish's HTTP round trips and polling, as a user of Batfish would see them. They
exclude container start (about 30 s, once) and the diagnostic questions (`fileParseStatus`,
`initIssues`, `parseWarning`, `ospfSessionCompatibility`), which run once per base snapshot. The
driver also records the wall time of each `docker exec`.

The final run ran alone on the machine and on mains power (2026-11-29 22:45 to 2026-11-30 00:11 UTC;
`results/final_logs/steps.txt`).

Most of Batfish's reach time is per question, about 0.2 s, and not per flow. A question with 20
flows and one with 32 flows took about the same time.

## Limitations

- No own-link lies as such: a lie about one's own link cost is an ordinary cost change in a
  configuration, which BL5 checks (`cost A B N`), and the attack-graph levels C1 to C4 are not
  Batfish questions.
- Stateful routers are not covered. IOS extended ACLs are stateless. Vendors that Batfish models
  with sessions (zone firewalls) would still not show the model's rule that a firewall which sees
  only one direction of a TCP connection drops it: `bidirectionalTraceroute` follows the first
  packet of each direction only, so a firewall that saw the SYN but not the SYN-ACK passes the
  reply. That rule is checked against real conntrack in the lab instead.
- Next hops are compared, not path costs. Batfish's metrics are in `raw/*.json`.
- When forward traffic is blocked, Batfish computes no reverse traces, so our `ret` is not checked
  in those cases. `ok` is checked in all of them.
- Batfish follows every ECMP branch, as our "some path" semantics does. Neither models per-flow
  hashing.
- Each deny rule is expanded to |src prefixes| x |dst prefixes| ACL lines. That is fine at these
  sizes, but it is not how an operator would write the policy.
