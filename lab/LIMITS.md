# Lab limits (Rust driver `ospfag-lab`)

## What is and is not checked

Checked against real routers of two independent OSPF implementations, FRRouting 10.4.1 and BIRD
2.0.12, each alone and both alternating in one network (`--router-impl frr|bird|mixed`), with
Linux 6.18 netfilter in the Docker Desktop VM:

* OSPF routes: next hops of every subnet prefix on every other router, and under a prefix lie the
  next hops of both advertised halves on every router except the liar;
* two-direction reach for every (source subnet, destination subnet, service): may (`ok`) and must,
  and **who answered** (the intended destination, the liar, or nobody);
* management access (TCP 2222) from every subnet to every router with `mgmt_from`;
* on-path routers of every session (routers that saw the forward packets of answered connections);
* deny rules, `INFRA`, `*` against named services, management INPUT rules, stateful routers
  (conntrack), and the prefix lie (hijack answers and the hijacked session's on-path routers);
* the events `cost`, `fail`, `withdraw` and `prefix`, applied at runtime after convergence, and
  sequences of them with `retreat` (undo the last event), such as lie then stop lying
  (`"prefix R1 dc; retreat"`), each phase compared with its own prediction;
* several OSPF areas: intra-area preference, summaries through border routers, equal costs over
  two border routers, and prefix lies from inside an area and from a border router;
* one real exploit end to end (`ospfag-lab exploit`): CVE-2021-41773 against the official
  httpd 2.4.49 image from every subnet, and a pivot from the compromised server to every other
  subnet and service, both through the real routers and filters.

Not checked:

* **Hosts and attack steps.** One probe per subnet stands for all its hosts and listens on every
  service port. One exploit is real (above); other services, vulnerabilities, router weaknesses
  and credentials are not emulated, and no lab run can measure an exploit's success probability
  (one run is one try of one exploit against one build), so p stays an input from EPSS or CVSS.
  The lab checks the network layer the attack graph is built on and that an exploit and a pivot
  behave as that layer says, not the attack-graph values (C0 to C4).
* **One prefix lie at a time** (the predictor accepts only one), TCP only, IPv4 only, default OSPF
  timers; areas without virtual links, stub or NSSA areas, or summarisation; convergence times are
  measured but there is nothing to compare them with.
* **Must-reach is a sample.** 16 source ports x 3 tries per check. With the 5-tuple ECMP hash
  (below) a connection keeps its path, and 16 ports reach every branch of a 2-way split except with
  probability 2^-15; deeper ECMP trees are sampled, not enumerated.
* **Route rows** cover subnet prefixes only; link prefixes are used only as management addresses
  (one per router and source: the address facing the source). With several areas the management
  address is the router id as a /32 on `mgmt0` in the router's home area (the model's target).
* **Stateful routers** are emulated with real conntrack (`--conntrack strict`, the default), which is
  the model's per-connection rule. `--conntrack replies-only` (the model's retired rule) is kept
  only as a diagnostic; it is not the model's rule. Only TCP connections are tracked; RELATED
  (ICMP errors) and UDP are not exercised.

## Lab problems found and fixed while porting (not model bugs)

* **Local routes of a prefix lie.** With only `ip route add local S/24 dev lo`, the liar forwarded the
  hijacked traffic into its dummy interface: without custom `ip rule`s the kernel keeps the `local`
  and `main` tables in one trie and the longest prefix wins across both, so the dummy's own /25
  routes beat the /24 local route. Fixed by also adding `local` routes for both halves (equal
  prefixes: `local` comes first).
* **ECMP hash.** With `fib_multipath_hash_policy=1` (the Python lab's setting), a forwarding router
  reuses the L4 hash that the sending socket stored in the packet (veth keeps it), and Linux TCP
  picks a new random hash for every SYN retransmission (`net.core.txrehash`). A connection could
  therefore switch ECMP branch between retransmissions: in the stateful ECMP scenario 15 of 16
  source ports eventually got an answer although half of them start on a branch that cannot work,
  and the result changed between re-checks. The routers now use policy 3 with the fields source and
  destination address, protocol, source and destination port (`fib_multipath_hash_fields=0x37`),
  which hashes the packet itself; a self-check reads both sysctls back.
* **Two labs at once.** A second run's build tears down the first run's lab. `run` and `teardown`
  now hold an exclusive lock (`%TEMP%\ospfag-lab.lock`).
* **A stale Docker endpoint.** Once in the second set of runs (BIRD pilot, between two runs of
  `prefix A7 dc2`), `docker network rm` failed with "has active endpoints" for a router container
  that no longer existed; neither `network disconnect -f` nor a dummy container of the same name
  cleared it, and only a restart of the Docker engine did. The run set stopped there (no result was
  affected; the scenario was rerun from scratch). Teardown now retries the removal up to six times,
  force-disconnecting the named endpoints in between, and reports the networks it could not remove.
* **BIRD looked converged too early.** BIRD reports stable, unchanging routing tables for a few
  seconds after its adjacencies come up and before it installs its routes, so the old "tables
  stable for three polls" test passed with empty tables. Convergence now also requires, from the
  observed Full adjacencies alone (not from the model), a kernel route on every router to every
  subnet reachable over them (and to both halves of a prefix lie). This is independent of the
  router implementation and of the predictions.

## Pilot size and memory

`inputs/lab/pilot_s3_a12_planted.json` (`ospfag generate --seed 3 --access 12 --acl-mode planted`):
22 routers, 41 links, 16 subnets, so the lab has 57 Docker networks and 60 containers (22 FRR
routers, 22 router sidecars, 16 probe hosts). `docker stats --no-stream` after convergence
(`run --stats`, `results/lab/pilot_s3_a12_planted/<scenario>/run<k>/stats.json`), six builds of
the 2026-11-29 rerun (02:18-02:44 UTC):

| container | count | mean MiB (6 builds) | max MiB | total MiB |
|---|---|---|---|---|
| router (FRR 10.4.1: watchfrr, zebra, mgmtd, ospfd, staticd) | 22 | 18.6-18.7 | 19.7 | 408-411 |
| router sidecar (Rust agent: idle, or one listener process) | 22 | 0.26-0.28 | 0.6 | 5.8-6.2 |
| probe host (Rust agent listening on 5 ports) | 16 | 0.54 | 0.55 | 8.6-8.7 |

The Rust agent is a 0.6 MB static binary; with it a sidecar or probe needs about 0.3-0.6 MiB
instead of 5.3-5.4 MiB with the Python agent, so the containers of the pilot total about 425 MiB
(Python lab: 613 MiB). During a probe round a probe host runs one thread (64 KiB stack) per
source port, up to 2 000 at once; this is not in the numbers above.

Whole Docker VM (`/proc/meminfo`, MemTotal 15 815 MiB; `vm_meminfo_mib` in every `stats.json`,
`vm_after.json` after the final teardown): MemAvailable 13 742-13 860 MiB with the pilot running
(six builds, within 120 MiB of each other, so the VM was otherwise quiet), 14 593 MiB after the
last teardown with no container of any tool running. The pilot therefore costs about **790 MiB**
(733-851) in the VM, almost twice the docker-stats sum: the rest is outside the containers' cgroups
(one containerd shim per container, network namespaces, bridges and veth pairs). The Python lab
measured about 1 200 MiB for the same lab. (`vm_before.json`, 12 342 MiB, was taken while another
tool's container was still running and is not used. During the first set of runs the VM was shared
with other tools and MemAvailable moved between 3.8 and 13.3 GiB; those readings are in
`results/lab/superseded_2026-11-29_old_stateful_rule/` and are not used either.)

## Maximum lab size

Per router: docker stats router 18.6 + sidecar 0.3 = **18.9 MiB**; with probes as in the pilot
(0.73 per router x 0.54 MiB) **19.3 MiB**; whole-VM cost of the pilot, 790 / 22 = **35.9 MiB**
(probes, shims and kernel network state included). GB below is taken as GiB (the unit docker
stats uses); 4 GiB are kept spare.

| WSL memory | usable for the lab | max routers, docker stats (18.9 MiB/router) | with probes (19.3) | whole-VM cost (35.9) |
|---|---|---|---|---|
| 15 GB (current) | 11 GiB = 11 264 MiB | 595 | 583 | **313** |
| 24 GB | 20 GiB = 20 480 MiB | 1 083 | 1 061 | **570** |

For planning use the last column: the container memory is now small, and the per-container
kernel and shim overhead dominates.

## Other limits seen before memory

* **Run time.** Pilot, 16 source ports x 3 tries: about 4 minutes per run (build 25 s, convergence
  25-33 s, 1 296 checks in 156 s, 4 on-path captures in 10-12 s, teardown 25 s). The number of
  checks grows with subnets squared (5 services per ordered pair); a check that gets no answer costs
  tries x timeout (9 s; 18 s when the handshake completes but nobody answers).
* **Polling.** Each convergence poll is one `docker exec` per router, 12 in parallel; polls are 2 s
  apart (16 polls in 31 s for the 22 pilot routers). From roughly 45-60 routers (extrapolated from
  the Python lab's 0.7-1.0 s per poll at 22 routers) one poll takes longer than the interval; polls
  then run back to back and convergence is detected later, not wrongly.
* **Source ports.** Each source probe has a block of 2 000 source ports per phase (main checks
  20 000, re-checks 24 000, captures 28 000, re-captures 30 000); `run` refuses more than
  2 000 / ports checks per source probe: 125 at 16 ports (the pilot needs 81: 15 x 5 services + 6
  management routers), about 23 subnets. Bigger networks need fewer ports per check or larger
  blocks (ports up to 32 767 are free).
* **Docker objects.** One bridge network per link and per subnet (57 for the pilot), created 6 at a
  time in about 3 s; no limit was approached.
* **One lab at a time** (lock file), and the lab shares the Docker VM with whatever else runs
  there: CPU load from parallel builds slowed builds and probes but caused no timing difference.
