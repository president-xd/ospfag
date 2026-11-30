# Real-router lab: `ospfag-lab`

The lab checks the model against real routers. `ospfag-lab` (crate `crates/lab`) takes an ospfag
network file, builds the same network out of real routers in Docker (FRRouting, BIRD 2, or both
mixed), watches what the real network does, and compares it with the model's predictions
(`ospfag::predict::predict`, the same output as `ospfag predict`).

The lab never changes the prediction code. It only uses the model's file loader, change parser and
service ports, so both sides work from the same files and events.

## Summary of results

- **170 runs, 337,015 checks, 0 differences.** Routes, reach in both directions, management access,
  routers on the path of each login, and who answers under a prefix lie, on FRRouting, BIRD, and
  both mixed in one network.
- **Networks:** the worked example, a stateful-firewall example, a 22-router company network, and
  three networks with several OSPF areas (two of them are where Batfish differs from the model or
  does not finish).
- **Changes:** link failures, cost changes, withdrawals, prefix lies, and lying then stopping.
- **One real exploit:** CVE-2021-41773 against Apache 2.4.49, sent through the real routers from every
  subnet, then a pivot from the hacked server to every other subnet and service. 3 runs, 42 checks
  each, all as predicted.
- **The lab found two real errors** in an early version of the model (stateful firewalls). Both were
  fixed in the model and now have their own tests (`results/lab/model_bugs.md`).

## Build

```powershell
$env:CARGO_TARGET_DIR = "target/lab"
cargo build --release -p ospfag-lab
```

`build.rs` also builds the probe agent (`crates/lab/agent`, no dependencies) as a static
`x86_64-unknown-linux-musl` binary with `rust-lld` and embeds it in the driver; the driver copies
it into every netshoot container. This needs the musl standard library
(`rustup target add x86_64-unknown-linux-musl`) and nothing else; the agent is built with
`--offline`.

## Docker images (pinned)

| image | use |
|---|---|
| `quay.io/frrouting/frr:10.4.1` | routers (zebra, mgmtd, ospfd, staticd) |
| `nicolaka/netshoot:v0.14` | probe hosts and router sidecars (iptables 1.8.11 nft, tcpdump, ss; runs the agent) |
| `ospfag-bird:1` | BIRD 2.0.12 routers, built from `lab/images/bird/Dockerfile` (pinned `debian:bookworm-slim` plus the `bird2`, `iproute2` and `procps` packages): `docker build -t ospfag-bird:1 lab/images/bird` |

## How to run

From the project root, with Docker running. Everything in `results/lab/` (about 5
hours): `sh lab/run_all.sh` (Git Bash). Single commands:

```
target\lab\release\ospfag-lab.exe run inputs\worked_example_ii.json --runs 3 --scenario baseline --scenario "cost R1 R3 1" --scenario "fail R2 R3" --scenario "withdraw R1 R2" --scenario "prefix R1 dc" --scenario "prefix R1 office"
target\lab\release\ospfag-lab.exe run inputs\lab\stateful_example.json --runs 3 --scenario baseline --scenario "cost R1 R4 20" --scenario "cost R1 R2 1"
target\lab\release\ospfag-lab.exe run inputs\worked_example_ii.json --runs 1 --internal
target\release\ospfag.exe generate --seed 3 --access 12 --acl-mode planted -o inputs\lab\pilot_s3_a12_planted.json
target\lab\release\ospfag-lab.exe run inputs\lab\pilot_s3_a12_planted.json --runs 3 --stats --scenario baseline --scenario "prefix A7 dc2"

target\lab\release\ospfag-lab.exe teardown       # removes every ospfag-lab- container and network
target\lab\release\ospfag-lab.exe stats          # docker stats of a running lab (after run --keep)
target\lab\release\ospfag-lab.exe table NET_STEM # rewrite results/lab/<NET_STEM>/table.md
```

Options of `run`: `--scenario SPEC` (repeatable; `baseline` or a change in the model's syntax:
`cost A B N`, `fail A B`, `withdraw A B`, `prefix R S`, or a sequence of them separated by `;`, where
`retreat` undoes the last event, as in `"prefix R1 dc; retreat"`: each phase is converged, observed
and compared with its own prediction), `--router-impl frr|bird|mixed` (every router FRR, every router
BIRD, or alternating in router order; default `frr`), `--runs K` (fresh lab per run, default 3),
`--ports N` source ports per check (16), `--tries T` per source port (3), `--timeout S` per TCP
connect and per answer read (3 s), `--stats` (docker stats after convergence), `--keep` (leave the
lab up), `--internal` (Docker `--internal` networks; only to reproduce why they cannot be used),
`--conntrack strict|replies-only` (stateful routers, see below; default `strict`), `--results DIR`
(default `results/lab`). Every scenario is checked with the model's parser before anything is
built. `run` and `teardown` hold an exclusive lock (`%TEMP%\ospfag-lab.lock`): one lab at a time.

Each run writes `results/lab/<net file stem>/<scenario>/run<k>/`: `predicted.json` (the
predictor's output), `observed.json`, `diffs.csv` (one line per difference, with its category and
the evidence), `summary.json` (counts), `run.log`, `config/` (the generated `frr.conf` and
iptables rules of every router, and `event.txt`, the commands of the runtime event) and, with
`--stats`, `stats.json`. `<scenario>/repeats.json` says whether all runs observed the same
results; `results/lab/<net>/table.md` is the table of all runs. Scenario directory names:
`baseline` or the spec with `_` for spaces, plus `__docker_internal` / `__replies_only_conntrack`.
`summary.json` also records the run's start (`started_utc`), the conntrack mode and the core's
stateful rule (`model_stateful_rule`: `per-connection`, or `legacy` if `OSPFAG_LEGACY_STATEFUL` was
set). Runs made before the 2026-11-29 model fix are in `results/lab/superseded_2026-11-29_old_stateful_rule/`.

## What the lab builds

Every Docker object is named `ospfag-lab-...` and labelled `ospfag.lab=1`; teardown removes
exactly the objects whose name starts with `ospfag-lab-` (other tools of the project also use
`ospfag-` names, e.g. `ospfag-batfish`; they are never touched).

* **One Docker bridge network per link** with the link's `prefix`; router `a` gets `.2`, router `b`
  gets `.3` (Docker reserves `.1`). **One network per subnet** with its `prefix`; the router gets
  `.254`, the probe host `.10`.
* **Routers** (`ospfag-lab-r-<id>`): FRR image, `--privileged`,
  `--sysctl net.ipv4.ip_forward=1`, ECMP hash `net.ipv4.fib_multipath_hash_policy=3` with
  `net.ipv4.fib_multipath_hash_fields=0x37` (source and destination address, protocol, source and
  destination port of the packet itself, so a connection keeps its equal-cost path; policy 1, the
  Python lab's setting, reuses the sending socket's hash, which Linux TCP re-randomizes on every SYN
  retransmission, see `LIMITS.md`) and
  `rp_filter=0` (the model has no reverse-path filter, and asymmetric costs give asymmetric paths);
  stateful routers also get `--sysctl net.netfilter.nf_conntrack_tcp_loose=0`. Interface names are
  found inside the container from the addresses (`ip -j addr`), never from eth order. Docker's
  default route is deleted. `frr.conf`: router-id `1.0.x.y`, every interface in its OSPF area
  (`ip ospf area N`: the link's area, the subnet's area; area 0 in a single-area network). With
  several areas, a dummy interface `mgmt0` holds the router's management address (its router id
  as a /32) in its home area (its lowest area), advertised as a passive stub, because the model
  routes management traffic to a router's own addresses in its home area; in a single-area
  network the management address is the interface facing the source, as before;
  link interfaces `ip ospf network point-to-point` and `ip ospf cost <this router's own outgoing
  cost>` (`cost_ab` on `a`, `cost_ba` on `b`); subnet interfaces `ip ospf passive`. Default OSPF
  timers. The configuration is pushed with `vtysh -f /etc/frr/frr.conf` after start (polled until
  ospfd reports every interface).
* **Sidecar per router** (`ospfag-lab-s-<id>`, netshoot, `--net container:<router>`, NET_ADMIN,
  NET_RAW): installs the filters with `iptables-restore`, runs `tcpdump` for the on-path checks and
  the router's listeners (management on TCP 2222 for routers with `mgmt_from`; the hijack
  listeners under a prefix lie), all in the router's network namespace.
* **Probe host per subnet** (`ospfag-lab-h-<subnet>`, netshoot, NET_ADMIN, `.10`, default route via
  `.254`) listening on every service port except mgmt (80, 5432, 23, 22, 445). One probe stands for
  all hosts of its subnet (the model's traffic groups are per subnet). Probes listen on every port,
  so "reach" means network reachability, whatever services the hosts of the file offer.

### Identity answers

Every listener is the agent (`ospfag-agent serve NAME PORT...`): it accepts a connection, sends
its own name and closes. Names: `host:<subnet>` for a probe host, `router:<id>` for a router (its
management listener, and its hijack listeners under a prefix lie). The probe client binds a fixed
source port, connects (timeout `--timeout`), reads one line (same timeout) and closes with an RST
(SO_LINGER 0, no TIME_WAIT); a source port succeeds when a name arrives in one of `--tries` tries
and records that name. So a check is "ok" only if **the intended destination answered**: a TCP
handshake alone (which the Python lab counted) no longer counts, and an answer from anyone else is
seen as such. Every reach, management and session check also has a field `answered_by`: the set
of names that answered, compared with the predicted answerer (the destination if `ok`, the liar if
`hijack_ok`, nobody otherwise).

### Why not `--internal` networks

Docker gives an `--internal` network the rules
`DOCKER-INTERNAL ! -s <subnet> -o br-X -j DROP` and `! -d <subnet> -i br-X -j DROP`, and the
Docker Desktop VM has `net.bridge.bridge-nf-call-iptables = 1`, so these rules also see bridged
frames. Everything a router forwards (and even OSPF hellos to 224.0.0.5) has an address outside
the bridge's own subnet and is dropped. Reproduced with
`ospfag-lab run inputs/worked_example_ii.json --runs 1 --internal`: no adjacency came up in 120 s,
the run is marked failed and all 131 differences are `lab problem`
(`results/lab/worked_example_ii/baseline__docker_internal/`; the Python lab saw the same,
`results/lab/python_lab/worked_example_ii/baseline__docker_internal/`). The lab therefore uses plain bridge networks with
`com.docker.network.bridge.enable_ip_masquerade=false` (no NAT) and
`com.docker.network.bridge.inhibit_ipv4=true` (the VM has no address on them, so it cannot route
into or out of the lab) and deletes Docker's default routes in the containers. Nothing on the
host or in Docker's own configuration is changed.

### Filters (the meaning of `crates/ospfag/src/reach.rs`)

* Each deny rule `(router, src_zone, dst_zone, service)` becomes, on that router, one
  `-A FORWARD -s <src prefix> -d <dst prefix> [-p tcp --dport <port>] -j DROP` for every pair of
  zone prefixes. Zone prefixes are the prefixes of the subnets of that zone; `INFRA` is every link
  prefix. Service `*` has no port match, so on a stateless router it also drops replies travelling
  from `src_zone` to `dst_zone`; a named service matches only its destination port, so it never
  matches replies.
* Traffic a router sends itself (OUTPUT) or terminates (INPUT) is not filtered, except management.
* Management: `-A INPUT -s <prefix> -p tcp --dport 2222 -j ACCEPT` for every prefix of every
  `mgmt_from` zone, then `-A INPUT -p tcp --dport 2222 -j DROP`.

### Stateful routers (`"stateful": true`)

The model's rule (`crates/ospfag/src/reach.rs`, since 2026-11-29), per connection: a connection
takes one forward and one return path; it works when the forward path passes the deny rules for
new traffic, the return path passes the reply filters, and every stateful router is on both paths
or on neither. The reverse `*` rules (`dst_zone -> src_zone`) do not apply to replies at a stateful
router that carried the connection. Must-reach: every forward and return path passes, none dead-ends,
and all cross the same stateful routers; on-path: routers on forward paths of working connections.

The lab's default, `--conntrack strict`, is a real stateful firewall in the router's own network
namespace (conntrack is per namespace). FORWARD chain of a stateful router, in this order:

```
-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A FORWARD -m conntrack --ctstate INVALID -j DROP
<the router's deny rules>
```

1. Packets of a connection this router has seen in both directions are `ESTABLISHED` and accepted
   before any deny rule, so reverse `*` rules never drop its replies.
2. A router on only one of the two paths sees half of the connection, and conntrack calls the rest
   `INVALID`: on the return path only, the SYN-ACK of an unknown connection is always invalid; on
   the forward path only, the client's handshake ACK is invalid in state SYN_SENT ("ACK is invalid:
   we haven't seen a SYN/ACK yet"). `nf_conntrack_tcp_loose=0` (set per container with
   `docker create --sysctl net.netfilter.nf_conntrack_tcp_loose=0`, checked after the build by reading
   `/proc/sys/net/netfilter/nf_conntrack_tcp_loose` in the router) stops conntrack from picking up any
   later packet of such a connection mid-stream. Both are dropped: "on both paths or on neither".
3. New forward traffic meets the deny rules.

`--conntrack replies-only` is **not the model's rule**: it drops INVALID packets only when they
come from a service port (replies), so a router on the forward path only lets the connection pass.
It reproduces the model's retired rule (before 2026-11-29); its scenario directories end in
`__replies_only_conntrack`, and on a network with stateful routers every difference it gives is
categorised `lab problem`. The two findings that led to the per-connection rule are in
`results/lab/model_bugs.md`.

### Prefix lie (`--scenario "prefix R S"`)

Applied at runtime after the first convergence, like the other events (`config/event.txt`):

* on R: `ip link add lie0 type dummy`, addresses `S.1/25` and `S.129/25` on it (generally: the two
  halves of S, one bit longer), FRR `interface lie0` / `ip ospf area 0` / `ip ospf passive`, so R's
  router LSA carries both halves as stub networks and every router that reaches R installs them
  (longest-prefix match beats S's /24, also on S's own router);
* R answers for every address of S: `ip route add local S/24 dev lo`, plus `local` routes for the
  two halves. The kernel keeps the `local` and `main` tables in one trie while there are no custom
  `ip rule`s, and in that trie the longest prefix wins across both tables; with only the /24 local
  route, the dummy interface's own /25 routes win and R forwards the traffic into `lie0` (seen in
  the first test). Equal-length `local` routes come before `main` ones;
* R's sidecar starts `ospfag-agent serve router:R 80 5432 23 22 445`.

R's FORWARD rules do not see the hijacked traffic (it is INPUT/OUTPUT), which is the model's
"no filter applies at R".

## Convergence

Every 2 s every router is polled (FRR: `vtysh -c "show ip ospf neighbor json"`; BIRD:
`birdc show ospf neighbors`; both: `ip -j route show`). The network has converged when every router
has exactly its expected neighbours (usable links: up and not withdrawn), all `Full`, none in
another state, every router has a kernel route to every subnet reachable over the observed Full
adjacencies (and to both halves of an active prefix lie), and every routing table was unchanged
for 3 polls in a row. The route test uses only what was observed, not the predictions; it was
added because BIRD keeps stable, still empty tables for a few seconds after its adjacencies come
up. After 120 s the run is marked failed. No fixed sleeps are used (router configuration, tcpdump
start and stop, and the hijack listeners are polled).

## BIRD routers (`--router-impl bird|mixed`)

A BIRD router runs `bird -f` in the `ospfag-bird:1` image. Its configuration (written to
`/etc/bird/bird.conf` and loaded with `birdc configure` for every change) has a `kernel` protocol
that exports every route with ECMP merging (`merge paths yes limit 16`), a `device` protocol, and
`ospf v2` with `ecmp yes limit 16` and area 0: every usable link interface is `type ptp`, with its
own `cost`, `hello 10` and `dead 40` (FRR's defaults, so mixed adjacencies come up), and every
subnet interface is a `stub`. Events rewrite the configuration: a cost is the interface `cost`, a
withdrawal drops the interface from the area, a prefix lie adds the dummy `lie0` as a stub. A
failure is `ip link set down` as for FRR. Filters, conntrack, the ECMP hash settings, the probes
and the observations are the same for both implementations (they live in the sidecar and the
kernel, not in the routing daemon). With `mixed`, routers alternate FRR, BIRD, FRR, ... in router
order, so most links join the two implementations.

## Events (applied at runtime, after the first convergence; then the lab converges again)

* `cost A B N`: `vtysh` on A, interface towards B, `ip ospf cost N`.
* `fail A B`: `ip link set <if> down` on both ends.
* `withdraw A B`: on A, `no ip ospf area 0` on the interface towards B.
* `prefix R S`: as above.
* `retreat` (in a sequence): the last event is undone exactly: the old cost, the link up again, the
  interface back in area 0, or the lie interface and its local routes removed.

The change is observed only after the second convergence. In a sequence each phase is observed
after its own convergence and compared with the prediction of the events applied so far (a retreat
is predicted as the state before the event it undoes).

## Observations

* **Routes**: for every router and every subnet of every other router, the next hops of the
  subnet prefix in `ip -j route` (`gateway` or `nexthops[]`), mapped from interface addresses to
  router names. Compared with `routes[router][subnet's router]`. Under a prefix lie also, for every
  router except R, the next hops of both halves, compared with `routes[router][R]`
  (field `lie_next_hops`).
* **Reach**: for every predicted (src subnet, dst subnet, service): from the src probe to the dst
  probe's address on the service port, from 16 different source ports, each up to 3 tries.
  may = the intended destination answered on at least one source port, must = on all. Compared:
  `ok` with may, `must` with must, `answered_by` (see above), and under a prefix lie `hijack_ok`
  with "R answered on at least one source port". Source ports differ per check, so the 5-tuple
  ECMP hash spreads them over equal-cost paths, and every try of one source port takes the same
  path. All checks of one source probe run at the same time; probes
  run one after the other.
* **Management**: the same from each subnet probe to the router on TCP 2222 (`ok`, `answered_by`).
  Address choice: if the source subnet is the router's own, its `.254` on that subnet; otherwise
  the router's address on the link of its own (lowest) next hop towards the source subnet in its
  real routing table, i.e. the interface facing the source. This is a link address, so it is in
  zone `INFRA`, which is the zone the model gives the management service.
* **On-path**: for each session, `tcpdump -i any` in every router's sidecar, filtered on client
  probe -> server probe address, destination port = session port, while the client probe connects
  (always 16 source ports x 3 tries). For every name that answered, the routers that saw a forward
  packet of a source port that name answered. `onpath` = those of the intended server (the model's
  on-path set: routers on permitted paths of a working session); `hijack_onpath` = those of the
  liar, compared with the prediction's `hijack_onpath` (routers that see the client's traffic,
  R included). The session's `ok`, `answered_by` and `hijack_ok` are compared as for reach.

## Comparison and categories

Every difference gets exactly one category, decided in this order (`categorize()` in
`crates/lab/src/compare.rs`; the deciding evidence goes into the `note` column of `diffs.csv`):

1. run not converged: `lab problem` if adjacencies were still missing, else `timing`;
2. routing tables changed between the end of convergence and the end of the observation: `timing`;
3. route difference: `lab problem` if a configured OSPF cost differs from the file (or, for lie
   routes, the lie is not set up), else `model bug`;
4. reach / mgmt / session difference in a `--conntrack replies-only` run of a network with stateful
   routers: `lab problem` (that mode is not the model's rule);
5. reach / mgmt / session difference: re-checked once with fresh source ports (re-captured for
   sessions); if the re-check agrees with the prediction: `timing`;
6. a failed lab self-check: `lab problem`. Self-checks: iptables rules equal the generated ones,
   every OSPF cost equals the file, the ECMP hash sysctls are set, every listener is up (probes,
   management, hijack),
   `nf_conntrack_tcp_loose=0` on stateful routers, and under a prefix lie both addresses on `lie0`,
   the three `local` routes and `lie0` in OSPF;
7. otherwise, if routes differ, the category of the route differences; else `model bug`.

A `model bug` from these rules is a claim to verify by hand (reproduce with the predictor alone);
the ones found are written up in `results/lab/model_bugs.md`.

## Detailed results

All runs: `sh lab/run_all.sh` (console logs `results/lab/*_console.log`), started 01:35 UTC on
2026-11-29 and finished 08:54 UTC, with the core's per-connection stateful rule and the lab's
default `--conntrack strict` (every `summary.json` records both). 16 source ports x 3 tries, 3 s
timeouts, every run from a fresh lab. 126 runs: every scenario below 3 times with FRR routers
(`frr`), 3 times with BIRD routers (`bird`) and 3 times with FRR and BIRD alternating (`mixed`).
173,034 checks, 173,034 equal, 0 differences. All runs below except the `--internal` diagnostic
converged, every lab self-check passed, routing tables did not change during the observation, and
the final teardown left no `ospfag-lab-` container or network. The checks of one scenario are the
same for the three implementations (the same rows, the same answers, the same hijacks), so the
tables below give one cell per scenario. Cells are agreeing/total checks per run (the same in all
runs of a scenario; a `; retreat` scenario has two observation phases, the lie and then the
network after the liar stopped, and its cells add both). "answers" counts the `answered_by` fields
of reach, management and sessions; "hijack" counts `hijack_ok` and `hijack_onpath` fields. Per-run
tables: `results/lab/<net>/table.md`; every difference with its evidence: `.../run<k>/diffs.csv`.
Run folders: `results/lab/<net>/<scenario>[__bird|__mixed]/run<k>/`.

Convergence (seconds from the build or event until the convergence test of the next section
passed; minimum to maximum over the runs):

| network | implementation | build | cost / fail | withdraw | prefix lie | retreat |
|---|---|---|---|---|---|---|
| worked example (ii) | frr | 20.3-26.4 | 6.3 | 38.3-44.3 | 10.3-12.3 | 6.3-12.3 |
| worked example (ii) | bird | 22.2-22.3 | 8.2-8.3 | 44.3 | 6.2-8.3 | 6.3-8.3 |
| worked example (ii) | mixed | 22.2 | 6.2-8.2 | 42.2 | 12.2 | 8.2 |
| stateful example | frr | 26.3 | 6.3 | - | - | - |
| stateful example | bird | 22.3 | 8.3 | - | - | - |
| stateful example | mixed | 22.2-28.3 | 6.3 | - | - | - |
| pilot | frr | 24.7-32.7 | - | - | 10.6-12.7 | 6.6-6.8 |
| pilot | bird | 26.6-26.7 | - | - | 6.6-8.7 | 8.6 |
| pilot | mixed | 26.6-28.6 | - | - | 6.6-8.6 | 6.6-8.7 |

One run takes 65-127 s on the worked example, 68-93 s on the stateful example and 216-415 s on the
pilot (16,295 s for all 126 runs, about 5 hours with the pauses between runs).

### Worked example (ii) (`inputs/worked_example_ii.json`, 3 routers)

| scenario | runs (frr / bird / mixed) | routes | reach ok | reach must | answers | mgmt | session ok | on-path | hijack | differences per run | repeats |
|---|---|---|---|---|---|---|---|---|---|---|---|
| baseline | 3 / 3 / 3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | - | 0 | identical |
| cost R1 R3 1 | 3 / 3 / 3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | - | 0 | identical |
| fail R2 R3 | 3 / 3 / 3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | - | 0 | identical |
| withdraw R1 R2 | 3 / 3 / 3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | - | 0 | identical |
| prefix R1 dc | 3 / 3 / 3 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 17/17 | 0 | identical |
| prefix R1 office | 3 / 3 / 3 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 15/15 | 0 | identical |
| prefix R1 dc; retreat | 3 / 3 / 3 | 20/20 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | 17/17 | 0 | identical |
| cost R1 R3 1; retreat | 3 / 3 / 3 | 16/16 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | - | 0 | identical |
| baseline `--internal` (diagnostic) | 1 / - / - | 0/8 | 20/60 | 20/60 | 24/65 | 4/4 | 0/1 | 0/1 | - | 131, all `lab problem` (no adjacency in 120 s) | - |

After `withdraw` the other end keeps the adjacency until its 40 s dead timer, hence the longer
convergence. After a retreat every route, answer and session is the baseline's again (the retreat
phase equals the baseline row, and the lie's `lie0` routes are gone everywhere). Under `prefix R1 dc`
every connection to `dc` from inet, dmz and office was answered by `router:R1` on all 16 ports,
never by `host:dc`; connections from `dc` got no answer (16 timeouts); the session A->D was
answered by R1 and seen by R1 and R2 (predicted `hijack_onpath` R1 R2); R2 and R3 route both halves
of 10.3.0.0/24 to R1 and R2 respectively, as `routes[*][R1]` predicts.

### Stateful example (`inputs/lab/stateful_example.json`, 5 routers, R2 stateful)

R1 -> R2 costs 10 and R3 -> R4 costs 5 (all other directions 1), so paths between R1 and R3 are
asymmetric; R5 hangs off R2; subnets a (R1), b (R3), c (R5); deny `A -> C *` on R2; management on
R2 from C and on R3 from A.

All runs use the current model (stateful firewalls judged per connection) and the default `--conntrack strict`.

* baseline: `a -> b` goes R1-R4-R3, its replies R3-R2-R1: the stateful R2 is on the return path
  only, **no session** (16 timeouts on every service; also management a -> R3); `b -> a` is the
  mirror case, R2 on the forward path only: **no session** either (16 of 16 ports `noanswer`: the
  SYN-ACK comes back via R4, R2 drops the client's ACK as INVALID); `c -> a` crosses R2 in both
  directions, **session works** although R2's reverse `*` rule `A -> C` matches the replies (with
  R2 stateless the predictor says `c -> a` false); `a -> c` is dropped by that rule as forward
  traffic.
* `cost R1 R4 20` (the event): R1 now reaches R3 via R2, so `a -> b` and `b -> a` cross R2 both
  ways and work; session Ha->Hb on R1 R2 R3; management a -> R3 works.
* `cost R1 R2 1`: equal-cost paths R1 -> R3 via R2 and via R4, R3 -> R1 only via R2: `a -> b` and
  `b -> a` work for the connections hashed via R2 only (7 to 10 of 16 ports): ok true, must false;
  session Ha->Hb seen by R1 R2 R3 (R4 carries only failing connections).

| scenario | runs (frr / bird / mixed) | routes | reach ok | reach must | answers | mgmt | session ok | on-path | differences per run | repeats |
|---|---|---|---|---|---|---|---|---|---|---|
| baseline | 3 / 3 / 3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0 | identical |
| cost R1 R4 20 | 3 / 3 / 3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0 | identical |
| cost R1 R2 1 | 3 / 3 / 3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0 | identical |

Before the model fix the same network showed two persistent `model bug` groups (forward-only
stateful router; stateful router with ECMP). They are written up, with the fix and these rerun
numbers, in `results/lab/model_bugs.md`; the runs that found them are in
`results/lab/superseded_2026-11-29_old_stateful_rule/stateful_example/`.

### Pilot (`inputs/lab/pilot_s3_a12_planted.json`, 22 routers, 41 links, 16 subnets)

Generated with the Rust generator: `ospfag generate --seed 3 --access 12 --acl-mode planted`.
Lie: `prefix A7 dc2` (A7, an access router with a weakness, advertises the halves of dc2).

| scenario | runs (frr / bird / mixed) | routes | reach ok | reach must | answers | mgmt | session ok | on-path | hijack | differences per run | repeats |
|---|---|---|---|---|---|---|---|---|---|---|---|
| baseline | 3 / 3 / 3 | 336/336 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | - | 0 | identical |
| prefix A7 dc2 | 3 / 3 / 3 | 378/378 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 81/81 | 0 | identical |
| prefix A7 dc2; retreat | 3 / 3 / 3 | 714/714 | 2400/2400 | 2400/2400 | 2600/2600 | 192/192 | 8/8 | 8/8 | 81/81 | 0 | identical |

Under the lie, 21 routers route both halves of 10.0.15.0/24 as `routes[*][A7]` predicts (42 extra
route rows). Of the 75 checks towards dc2, the 67 with `hijack_ok` true were answered by
`router:A7` on all 16 source ports, the 8 with `hijack_ok` false (all 5 from inet: E1 drops
`INET -> DC *`; 3 of 5 from dmz: C4 drops login, ssh and smb from DMZ to DC) got no answer at all,
and `host:dc2` never answered; all 75 checks from dc2 timed out. The three hijacked sessions were
answered by A7 and seen exactly by the predicted routers (A1 A7 D3, A6 A7 D3, and A7 alone for the
client in A7's own subnet). The same holds with BIRD routers and in the mixed network (in the
mixed pilot A7 is a BIRD router, so the lie is a BIRD stub advertisement read by FRR neighbours).
Memory: `lab/LIMITS.md`.

### Several OSPF areas (`inputs/lab/areas_s3_a8_planted.json`, 17 routers, 31 links, 12 subnets, 3 areas)

Generated with `ospfag generate --seed 3 --access 8 --acl-mode planted --areas`: the core, the edge
and the data centres are the backbone (area 0); distribution router D1 heads area 1 and D2 area 2,
and since every access router is dual-homed to both, D1 and D2 are border routers of areas 0, 1
and 2. Routes are compared per subnet (`subnet_routes` of the prediction), because a router's
subnets can be in different areas. Lies: `prefix A5 dc1` (an access router inside area 1 hijacks a
backbone subnet: its halves reach the other areas only as summaries of the border routers) and
`prefix D1 office7` (a border router hijacks a subnet of area 2 from its home area, the backbone).
One run per scenario and implementation, from a fresh lab each.

| scenario | runs (frr / bird / mixed) | routes | reach ok | reach must | answers | mgmt | session ok | on-path | hijack | differences per run |
|---|---|---|---|---|---|---|---|---|---|---|
| baseline | 1 / 1 / 1 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | - | 0 |
| cost D2 A1 5 | 1 / 1 / 1 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | - | 0 |
| fail A1 D1 | 1 / 1 / 1 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | - | 0 |
| fail D1 C2 | 1 / 1 / 1 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | - | 0 |
| withdraw D2 C4 | 1 / 1 / 1 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | - | 0 |
| prefix A5 dc1 | 1 / 1 / 1 | 224/224 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 59/59 | 0 |
| prefix D1 office7 | 1 / 1 / 1 | 224/224 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 55/55 | 0 |
| prefix A5 dc1; retreat | 1 / 1 / 1 | 416/416 | 1320/1320 | 1320/1320 | 1520/1520 | 192/192 | 8/8 | 8/8 | 59/59 | 0 |

24 runs, 64,959 checks, 0 differences; the checks of a scenario are the same with FRR, BIRD and
the mixed network.

### The multi-area network where Batfish differs (`inputs/lab/gen_a4_planted_s1_areas.json`, 11 routers)

The 4-access multi-area network of the Batfish corpus (`results/bl_batfish/nets/`), on which
Batfish disagrees with the model (it passes no route of area 1 into area 2 through the border
routers, and reaches a border router over a costlier path; see `baselines/batfish/README.md`).
Run on real routers with the scenarios where Batfish differs most:

| scenario | runs (frr / bird) | routes | reach ok | reach must | answers | mgmt | session ok | on-path | differences per run |
|---|---|---|---|---|---|---|---|---|---|
| baseline | 1 / 1 | 80/80 | 280/280 | 280/280 | 308/308 | 24/24 | 4/4 | 4/4 | 0 |
| fail A3 D2 | 1 / 1 | 80/80 | 280/280 | 280/280 | 308/308 | 24/24 | 4/4 | 4/4 | 0 |
| cost A1 D1 1 | 1 / 1 | 80/80 | 280/280 | 280/280 | 308/308 | 24/24 | 4/4 | 4/4 | 0 |

6 runs, 5,880 checks, 0 differences: FRR and BIRD route as the model does (for example A1 in area 2
reaches office2 in area 1 through border router D2), so the difference is Batfish's.

### The multi-area network where Batfish's OSPF does not converge (`inputs/lab/gen_a16_planted_s1_areas.json`, 27 routers)

The 16-access multi-area network of the Batfish corpus (`results/bl_batfish/nets/`), on which Batfish
stops with `BdpOscillationException` ("OSPF did not converge after 100000 iterations") while computing
its data plane, so it cannot be compared there (see `baselines/batfish/README.md`). Run on real routers
with the base network and the six changes of the Batfish corpus for this network (2026-11-29, 20:55 to
22:10 UTC; 74 containers and 71 Docker networks per run, 274 to 329 s per run):

| scenario | runs (frr / bird) | routes | reach ok | reach must | answers | mgmt | session ok | on-path | hijack | differences per run |
|---|---|---|---|---|---|---|---|---|---|---|
| baseline | 1 / 1 | 520/520 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 0/0 | 0 |
| fail C1 C2 | 1 / 1 | 520/520 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 0/0 | 0 |
| fail A7 D4 | 1 / 1 | 520/520 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 0/0 | 0 |
| cost A3 D4 1 | 1 / 1 | 520/520 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 0/0 | 0 |
| cost D3 A11 54 | 1 / 1 | 520/520 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 0/0 | 0 |
| withdraw D4 C2 | 1 / 1 | 520/520 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 0/0 | 0 |
| prefix D3 office9 | 1 / 1 | 572/572 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 95/95 | 0 |

14 runs, 93,142 checks, 0 differences: FRR and BIRD converge on this network and route as the model
does, so the network is valid OSPF and the failure is in Batfish's own OSPF computation.

### A real exploit and a pivot (`ospfag-lab exploit`)

`ospfag-lab exploit NET.json [--router-impl frr|bird|mixed]` builds the lab and converges as
`run` does, then starts the Docker official image `httpd:2.4.49` (Apache httpd 2.4.49, CVE-2021-41773:
path traversal to code execution with mod_cgid; in CISA KEV) at `.20` of the subnet of the host
whose http service has that CVE (or names Apache httpd 2.4.49), configured as in the public
reproductions (mod_cgid loaded, the root directory not denied), with its default route via the
subnet's router. Then:

1. from every other subnet's probe, the published exploit request
   (`POST /cgi-bin/.%2e/.%2e/.%2e/.%2e/bin/sh` with a shell script as the body); it works when the
   server runs the script and returns its output;
2. from inside the compromised server, through the exploit, a TCP connection (bash `/dev/tcp`)
   to every other subnet's probe on every service port; it works when the probe's name comes back.

Each outcome is compared with the model's two-direction reach: source subnet to the server's
subnet on http for step 1, the server's subnet to the destination subnet and service for step 2.
`inputs/versions_example_cves.json` (its CVEs picked by `ospfag-ingest versions`; web1 is Apache
httpd 2.4.49 in the DMZ), results in `results/lab/versions_example_cves/exploit_<impl>/summary.json`:

| implementation | checks | agree | worked in the lab |
|---|---|---|---|
| frr | 42 | 42 | 12 |
| bird | 42 | 42 | 12 |
| mixed | 42 | 42 | 12 |

The exploit works from inet (the attacker's start), dc1 and dc2, and fails from the four offices:
the edge router E1, which serves the DMZ, drops DMZ to OFFICE for every service, which includes the
server's replies (the predicted "no" cases time out). From the compromised server the attacker
reaches the data centres only on http and db (C1 drops DMZ to DC login, ssh and smb), every service
in inet, and no office (the same E1 rule), exactly as predicted. What a lab cannot give is the success probability of an
exploit: one run is one try of one exploit against one build, so p stays an input (EPSS or CVSS).
The first runs of this command failed every exploit because the configuration edit missed the
tab-indented `LoadModule cgid_module` line of the image (Apache then served `/bin/sh` as a file);
fixed and rerun, and only the rerun is kept.

## Evidence checklist

* 127 runs (`results/lab/*/*/run*/summary.json`): 126 measured runs (42 FRR, 42 BIRD, 42 mixed)
  and the `--internal` diagnostic, all with `conntrack: strict` and
  `model_stateful_rule: per-connection`.
* Routes 100 % equal in every converged run (8, 12, 16, 20, 336, 378 or 714 rows per run).
* Reach, must, answers, management, on-path and hijack: 100 % equal in every scenario of the worked
  example, the stateful example and the pilot, with every implementation (0 differences in 126
  runs, 173,034 checks). The only differences are the deliberate `--internal` diagnostic (131, all
  `lab problem`). No `timing` differences; every lab self-check passed; routing tables stayed
  stable during every observation.
* Every scenario ran 3 times from a fresh lab per implementation; `repeats.json` says identical for
  all of them.
* Several OSPF areas (added later the same day, with the multi-area core): 30 more runs, one per
  scenario and implementation (24 on the 3-area network with FRR, BIRD and mixed, 6 on the Batfish
  corpus network with FRR and BIRD), 70,839 checks, 0 differences. With them the lab has 156
  measured runs and 243,873 checks, all equal.
* The multi-area network on which Batfish's OSPF does not converge (added that evening): 14 more runs,
  the base network and its six Batfish corpus changes with FRR and BIRD, 93,142 checks, 0 differences.
  With them the lab has 170 measured runs and 337,015 checks, all equal.
* The real exploit (`ospfag-lab exploit`): 3 runs (FRR, BIRD, mixed), 42 checks each, all equal;
  12 exploit or pivot steps worked in each run, and every one the model predicted as blocked failed.
* The two stateful findings of the first set of runs (old model) are fixed in the core and recorded
  in `results/lab/model_bugs.md`; the runs that found them are in
  `results/lab/superseded_2026-11-29_old_stateful_rule/`.
* Teardown: `docker ps -a` and `docker network ls` list no `ospfag-lab-` object after the last
  run.
