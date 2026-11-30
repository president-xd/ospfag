# BL4: NetworKit dynamic shortest paths vs. our incremental SPF

Written by `bl-networkit bench` on 2026-11-30 10:19 UTC. NetworKit 11.3 on Python 3.12.16 (numpy 2.5.5), in Docker image `ospfag-networkit:1` (image id `sha256:9c55e3fb4be4c4d61626c8aa9fa4d42beb4e7fe29a90b86f6daecea86b72df80`), base image `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`. Pinned packages: networkit==11.3, numpy==2.5.5, scipy==1.18.1, tabulate==0.10.0. NetworKit threads: 1. CPU: 13th Gen Intel(R) Core(TM) i5-13420H. Our side: `ospfag::routing` in a release build, one thread, on the host (windows).

Timing needs an otherwise idle machine; the conditions of the final run (power, other jobs) are in `results/final_logs/steps.txt`. Rerun: `CARGO_TARGET_DIR=target/bl-networkit cargo run --release -p bl-networkit -- bench`.

Networks: generated company networks (`ospfag::generate::enterprise`, filters `planted`) with 4, 8, 16, 32, 64, 128, 256 access routers, seeds 1, 2, 3; and one file per real map in `inputs/real/` (`*_policy_s1.json`). Events: 40 per network, in pairs that put the network back: a link failure and its repair, a cost change of one direction to a random value in 1..65535 and its restoration, a cost change to 1 and its restoration (seeded, `ospfag::generate::Rng`, base seed 4). Both sides get the same events: we apply them to the `Network`; NetworKit gets the arcs they change. Every time is the minimum over 3 identical repeats of the whole event sequence. Per-event rows are in `events.csv`; raw adapter input and output in `runs/`.

**Main findings.** (1) NetworKit's `DynAPSP`, rebuilt from scratch for the events it does not support, and static `APSP` give exactly our distances: 0 differences. This DynAPSP setup is the BL4 NetworKit result in the tables below. (2) NetworKit's `DynDijkstra` (one instance per source) is **not** correct on these graphs: 20888 wrong distances in 375 of 1480 events when the instances live through the event sequence, and 52 events wrong even when the instances are built fresh just before the event. Wrong values are both too small and too large: 9671 of 20888 (long-lived) and 527 of 621 (fresh) are smaller than the true distance. `baselines/networkit/dyndijkstra_bug.py` shows two such errors cut down to small graphs (14 nodes, undirected, one edge removal; 6 nodes, directed, one link repair) and where in DynDijkstra's code they come from (see the README). DynDijkstra times are listed for reference only.

## What NetworKit supports

The dynamic shortest-path classes in `networkit.distance` are `DynDijkstra` (weighted, one source), `DynBFS` (unweighted, one source), `DynAPSP` (all pairs) and `DynPrunedLandmarkLabeling` (unweighted). Our routing graph is weighted and directed, so `DynDijkstra` and `DynAPSP` are the two that apply. The table is a probe that runs inside the container on every run: a 4-node directed graph is changed, the class is told, and its distances are checked against static `APSP`. *Accepted* means no error and right distances on that small graph; it does not mean correct in general (see Correctness).

| event type | DynDijkstra | DynAPSP |
|---|---|---|
| EDGE_ADDITION | accepted | accepted |
| EDGE_REMOVAL | accepted | raised RuntimeError: event type not allowed. Edge insertions and edge weight decreases only. |
| EDGE_WEIGHT_UPDATE (increase) | accepted | raised RuntimeError: event type not allowed. Edge insertions and edge weight decreases only. |
| EDGE_WEIGHT_UPDATE (decrease) | accepted | raised RuntimeError: event type not allowed. Edge insertions and edge weight decreases only. |
| EDGE_WEIGHT_INCREMENT (positive) | accepted | raised RuntimeError: event type not allowed. Edge insertions and edge weight decreases only. |
| EDGE_WEIGHT_INCREMENT (negative) | accepted, wrong distances | accepted |

How each class is used (always: change the graph first, then tell the class):

- **DynAPSP** (the BL4 NetworKit result): `update` accepts only `EDGE_ADDITION` and `EDGE_WEIGHT_INCREMENT` with a negative increment. A repair is passed as two additions, one arc at a time; a cost decrease as one negative increment. A failure (arc removal) or a cost increase is not supported, so for those events the instance is rebuilt from scratch with `run()`, as a user of the library would have to do. These events are counted as *rebuilt* and their time is the rebuild time.
- **APSP** (static): run from scratch on the changed graph after every event (the from-scratch reference).
- **DynDijkstra**: one instance per source router, kept through the whole event sequence. Every event goes to `updateBatch` of every instance: a failure as two `EDGE_REMOVAL`s, a repair as two `EDGE_ADDITION`s, a cost change as `EDGE_WEIGHT_UPDATE` with the new weight (its code reads the event weight as the new weight; the probe shows that `EDGE_WEIGHT_INCREMENT` gives wrong distances). It accepts every event type we use. Its Python constructor always keeps predecessor lists and path counts. The time is a Python loop over the instances, one call per source; the same loop with empty batches takes 0.0196 ms (median over networks). *DynDijkstra-fresh* (correctness only, not timed): new instances built on the graph just before the event, then given the event.

Only the update or run calls are timed inside the container (`time.perf_counter_ns`); Docker, JSON, graph edits and reading distances out are not. Python's garbage collector is off during the run.

## Correctness

In the start state and after every event, every source-target distance of each NetworKit result is compared with ours, unreachable pairs included (NetworKit's largest double = our INF). *Ours* = `routing::update_in_place` applied event by event (it changes only the affected rows and records them for undo); it is also compared with `routing::compute` on the changed network (all distances, next hops and arcs). **The comparison is distances only**: NetworKit gives distances, while our update also keeps the equal-cost next-hop sets, and our times include building them. *events exact* = DynAPSP and APSP equal ours and our update equals our compute.

| set | routers | nets | events | states compared | distances compared per result | of which unreachable | differences DynAPSP | differences APSP | events exact | ours update = compute (events) | DynDijkstra: wrong distances (events) | DynDijkstra-fresh: wrong distances (events) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| enterprise, 4 access | 11 | 3 | 120 | 123 | 14883 | 0 | 0 | 0 | 120 | 120 | 0 (0) | 0 (0) |
| enterprise, 8 access | 17 | 3 | 120 | 123 | 35547 | 0 | 0 | 0 | 120 | 120 | 211 (29) | 1 (1) |
| enterprise, 16 access | 27 | 3 | 120 | 123 | 89667 | 0 | 0 | 0 | 120 | 120 | 107 (14) | 3 (1) |
| enterprise, 32 access | 47 | 3 | 120 | 123 | 271707 | 0 | 0 | 0 | 120 | 120 | 9 (9) | 1 (1) |
| enterprise, 64 access | 87 | 3 | 120 | 123 | 930987 | 0 | 0 | 0 | 120 | 120 | 1809 (49) | 6 (4) |
| enterprise, 128 access | 167 | 3 | 120 | 123 | 3430347 | 0 | 0 | 0 | 120 | 120 | 322 (54) | 23 (5) |
| enterprise, 256 access | 327 | 3 | 120 | 123 | 13152267 | 0 | 0 | 0 | 120 | 120 | 7906 (53) | 41 (10) |
| zoo-Abilene | 11 | 1 | 40 | 41 | 4961 | 0 | 0 | 0 | 40 | 40 | 0 (0) | 0 (0) |
| zoo-Aarnet | 19 | 1 | 40 | 41 | 14801 | 200 | 0 | 0 | 40 | 40 | 0 (0) | 0 (0) |
| zoo-AttMpls | 25 | 1 | 40 | 41 | 25625 | 0 | 0 | 0 | 40 | 40 | 0 (0) | 0 (0) |
| zoo-Geant2010 | 37 | 1 | 40 | 41 | 56129 | 0 | 0 | 0 | 40 | 40 | 0 (0) | 0 (0) |
| zoo-Bellcanada | 48 | 1 | 40 | 41 | 94464 | 352 | 0 | 0 | 40 | 40 | 0 (0) | 0 (0) |
| zoo-Surfnet | 50 | 1 | 40 | 41 | 102500 | 98 | 0 | 0 | 40 | 40 | 0 (0) | 0 (0) |
| zoo-Uninett2010 | 74 | 1 | 40 | 41 | 224516 | 438 | 0 | 0 | 40 | 40 | 3715 (23) | 184 (4) |
| rf-AS3967 | 79 | 1 | 40 | 41 | 255881 | 0 | 0 | 0 | 40 | 40 | 1392 (28) | 119 (6) |
| rf-AS1755 | 87 | 1 | 40 | 41 | 310329 | 0 | 0 | 0 | 40 | 40 | 699 (30) | 43 (4) |
| rf-AS1221 | 104 | 1 | 40 | 41 | 443456 | 614 | 0 | 0 | 40 | 40 | 43 (11) | 1 (1) |
| rf-AS6461 | 138 | 1 | 40 | 41 | 780804 | 0 | 0 | 0 | 40 | 40 | 28 (5) | 25 (4) |
| zoo-GtsCe | 149 | 1 | 40 | 41 | 910241 | 0 | 0 | 0 | 40 | 40 | 0 (0) | 0 (0) |
| zoo-Colt | 153 | 1 | 40 | 41 | 959769 | 608 | 0 | 0 | 40 | 40 | 0 (0) | 0 (0) |
| rf-AS3257 | 161 | 1 | 40 | 41 | 1062761 | 0 | 0 | 0 | 40 | 40 | 1459 (35) | 59 (6) |
| zoo-Cogentco | 197 | 1 | 40 | 41 | 1591169 | 1920 | 0 | 0 | 40 | 40 | 0 (0) | 0 (0) |
| rf-AS1239 | 315 | 1 | 40 | 41 | 4068225 | 0 | 0 | 0 | 40 | 40 | 3188 (35) | 115 (5) |
| all | 11-327 | 37 | 1480 | 1517 | 28831036 | 4230 | 0 | 0 | 1480 | 1480 | 20888 (375) | 621 (52) |

Result: **DynAPSP (with rebuilds) and static APSP equal ours in every distance, after every event, on every network; our update equals our compute after every event**. Values in NetworKit's output that were not whole numbers: 0. A wrong distance in a long-lived DynDijkstra instance can stay wrong through later events, so its counts include carried-over errors; the *fresh* column counts only errors made by the event's own update.

## Update time per event, by network size

Milliseconds, median over the events of the set (p90 in brackets). DynAPSP handles two kinds of events very differently, so the first table compares like with like. *Can update*: repairs and cost decreases, which DynAPSP updates incrementally. *Must rebuild*: failures and cost increases, where DynAPSP is rebuilt from scratch. *ratio* = NK DynAPSP median / our update median (below 1: NetworKit faster). Our update always includes the next-hop sets; NetworKit's numbers are distances only.

| set | routers | arcs | nets | can update: events | NK DynAPSP update | ours update | ratio | must rebuild: events | NK DynAPSP rebuild | ours update | ratio |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| enterprise, 4 access | 11 | 38 | 3 | 60 | 0.0010 (0.0021) | 0.0051 (0.0104) | 0.2061x | 60 | 0.0083 (0.0101) | 0.0060 (0.0110) | 1.378x |
| enterprise, 8 access | 17 | 62 | 3 | 60 | 0.0014 (0.0025) | 0.0072 (0.0094) | 0.1977x | 60 | 0.0198 (0.0240) | 0.0083 (0.0114) | 2.368x |
| enterprise, 16 access | 27 | 102 | 3 | 60 | 0.0021 (0.0041) | 0.0150 (0.0211) | 0.1434x | 60 | 0.0549 (0.0591) | 0.0173 (0.0268) | 3.181x |
| enterprise, 32 access | 47 | 182 | 3 | 60 | 0.0029 (0.0052) | 0.0209 (0.0412) | 0.1401x | 60 | 0.2150 (0.2267) | 0.0241 (0.0483) | 8.939x |
| enterprise, 64 access | 87 | 342 | 3 | 60 | 0.0048 (0.0096) | 0.0776 (0.1111) | 0.0618x | 60 | 0.7821 (0.7980) | 0.0882 (0.1180) | 8.867x |
| enterprise, 128 access | 167 | 662 | 3 | 60 | 0.0087 (0.0167) | 0.2106 (0.3122) | 0.0415x | 60 | 3.013 (3.068) | 0.2363 (0.3624) | 12.75x |
| enterprise, 256 access | 327 | 1302 | 3 | 60 | 0.0204 (0.0395) | 0.2993 (0.9274) | 0.0683x | 60 | 12.08 (12.15) | 0.3423 (0.9606) | 35.29x |
| zoo-Abilene | 11 | 28 | 1 | 20 | 0.0011 (0.0018) | 0.0062 (0.0078) | 0.1789x | 20 | 0.0074 (0.0084) | 0.0062 (0.0081) | 1.188x |
| zoo-Aarnet | 19 | 48 | 1 | 19 | 0.0014 (0.0029) | 0.0088 (0.0110) | 0.1561x | 19 | 0.0200 (0.0236) | 0.0097 (0.0139) | 2.066x |
| zoo-AttMpls | 25 | 112 | 1 | 20 | 0.0023 (0.0033) | 0.0126 (0.0177) | 0.1829x | 20 | 0.0494 (0.0530) | 0.0149 (0.0222) | 3.324x |
| zoo-Geant2010 | 37 | 112 | 1 | 20 | 0.0026 (0.0047) | 0.0211 (0.0287) | 0.1242x | 20 | 0.1015 (0.1069) | 0.0234 (0.0340) | 4.346x |
| zoo-Bellcanada | 48 | 128 | 1 | 20 | 0.0029 (0.0063) | 0.0269 (0.0372) | 0.1081x | 20 | 0.1934 (0.1997) | 0.0288 (0.0449) | 6.716x |
| zoo-Surfnet | 50 | 136 | 1 | 20 | 0.0033 (0.0054) | 0.0321 (0.0397) | 0.1032x | 20 | 0.2201 (0.2282) | 0.0335 (0.0462) | 6.570x |
| zoo-Uninett2010 | 74 | 202 | 1 | 20 | 0.0043 (0.0079) | 0.0691 (0.0958) | 0.0620x | 20 | 0.4802 (0.5001) | 0.0736 (0.1019) | 6.530x |
| rf-AS3967 | 79 | 294 | 1 | 20 | 0.0051 (0.0095) | 0.0885 (0.1234) | 0.0582x | 20 | 0.6407 (0.6583) | 0.0927 (0.1562) | 6.908x |
| rf-AS1755 | 87 | 322 | 1 | 20 | 0.0056 (0.0084) | 0.0903 (0.1204) | 0.0624x | 20 | 0.8087 (0.8249) | 0.1022 (0.1325) | 7.913x |
| rf-AS1221 | 104 | 302 | 1 | 20 | 0.0053 (0.0100) | 0.0953 (0.1551) | 0.0554x | 20 | 0.9318 (0.9524) | 0.1007 (0.1785) | 9.258x |
| rf-AS6461 | 138 | 744 | 1 | 20 | 0.0079 (0.0148) | 0.1274 (0.3201) | 0.0619x | 20 | 2.364 (2.402) | 0.1327 (0.3582) | 17.81x |
| zoo-GtsCe | 149 | 386 | 1 | 20 | 0.0093 (0.0208) | 0.2065 (0.2917) | 0.0452x | 20 | 1.915 (1.945) | 0.2167 (0.4003) | 8.837x |
| zoo-Colt | 153 | 354 | 1 | 20 | 0.0088 (0.0134) | 0.1544 (0.2267) | 0.0573x | 20 | 2.058 (2.071) | 0.1785 (0.2261) | 11.52x |
| rf-AS3257 | 161 | 656 | 1 | 20 | 0.0099 (0.0225) | 0.1751 (0.3411) | 0.0567x | 20 | 2.689 (3.023) | 0.2213 (0.4103) | 12.15x |
| zoo-Cogentco | 197 | 486 | 1 | 20 | 0.0117 (0.0200) | 0.3164 (0.3397) | 0.0369x | 20 | 3.228 (3.272) | 0.3148 (0.3722) | 10.25x |
| rf-AS1239 | 315 | 1944 | 1 | 20 | 0.0158 (0.0277) | 0.4310 (1.660) | 0.0366x | 20 | 12.96 (13.04) | 0.4636 (1.720) | 27.96x |
| all | 11-327 | 202 | 37 | 739 | 0.0035 (0.0167) | 0.0343 (0.3083) | 0.1016x | 739 | 0.4813 (11.98) | 0.0370 (0.3231) | 13.01x |

All events of the set together, with the from-scratch times. *NK DynAPSP* = its time for every event (update or rebuild). DynDijkstra gives wrong distances (see Correctness); its column is for reference only.

| set | routers | events | changed distances per event (median / max) | NK DynAPSP | ours update | ratio | NK APSP from scratch | ours compute | NK DynDijkstra (reference) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| enterprise, 4 access | 11 | 120 | 10 / 36 | 0.0057 (0.0095) | 0.0054 (0.0105) | 1.053x | 0.0045 (0.0057) | 0.0104 (0.0159) | 0.0050 (0.0075) |
| enterprise, 8 access | 17 | 120 | 16 / 49 | 0.0109 (0.0222) | 0.0074 (0.0105) | 1.472x | 0.0095 (0.0128) | 0.0145 (0.0171) | 0.0083 (0.0124) |
| enterprise, 16 access | 27 | 120 | 38 / 190 | 0.0279 (0.0575) | 0.0156 (0.0229) | 1.786x | 0.0292 (0.0352) | 0.0370 (0.0498) | 0.0127 (0.0254) |
| enterprise, 32 access | 47 | 120 | 46 / 205 | 0.1055 (0.2228) | 0.0222 (0.0445) | 4.740x | 0.1215 (0.1309) | 0.1227 (0.1338) | 0.0221 (0.0365) |
| enterprise, 64 access | 87 | 120 | 94.5 / 711 | 0.3846 (0.7924) | 0.0834 (0.1152) | 4.611x | 0.4802 (0.5009) | 0.5063 (0.5243) | 0.0457 (0.0965) |
| enterprise, 128 access | 167 | 120 | 166 / 2682 | 1.487 (3.055) | 0.2195 (0.3278) | 6.774x | 1.997 (2.035) | 1.916 (1.935) | 0.0848 (0.3638) |
| enterprise, 256 access | 327 | 120 | 326 / 6617 | 5.975 (12.14) | 0.3338 (0.9581) | 17.90x | 8.469 (8.623) | 7.034 (7.165) | 0.2788 (0.8172) |
| zoo-Abilene | 11 | 40 | 11.5 / 26 | 0.0056 (0.0077) | 0.0062 (0.0079) | 0.9050x | 0.0037 (0.0047) | 0.0095 (0.0106) | 0.0044 (0.0069) |
| zoo-Aarnet | 19 | 40 | 34 / 96 | 0.0043 (0.0214) | 0.0087 (0.0126) | 0.4994x | 0.0085 (0.0111) | 0.0128 (0.0148) | 0.0102 (0.0150) |
| zoo-AttMpls | 25 | 40 | 27.5 / 123 | 0.0263 (0.0518) | 0.0141 (0.0199) | 1.857x | 0.0261 (0.0316) | 0.0303 (0.0361) | 0.0147 (0.0345) |
| zoo-Geant2010 | 37 | 40 | 59.5 / 348 | 0.0499 (0.1060) | 0.0231 (0.0317) | 2.164x | 0.0655 (0.0720) | 0.0677 (0.0750) | 0.0235 (0.0381) |
| zoo-Bellcanada | 48 | 40 | 88 / 592 | 0.0787 (0.1992) | 0.0275 (0.0414) | 2.860x | 0.0786 (0.0861) | 0.0780 (0.0856) | 0.0271 (0.0378) |
| zoo-Surfnet | 50 | 40 | 122.5 / 296 | 0.1076 (0.2254) | 0.0331 (0.0462) | 3.250x | 0.1079 (0.1162) | 0.1070 (0.1137) | 0.0293 (0.0508) |
| zoo-Uninett2010 | 74 | 40 | 146 / 1313 | 0.2366 (0.4869) | 0.0719 (0.1003) | 3.291x | 0.2276 (0.2395) | 0.2454 (0.2499) | 0.0380 (0.0886) |
| rf-AS3967 | 79 | 40 | 98 / 1413 | 0.3139 (0.6558) | 0.0922 (0.1405) | 3.403x | 0.3563 (0.3698) | 0.3749 (0.3818) | 0.0567 (0.2379) |
| rf-AS1755 | 87 | 40 | 114 / 766 | 0.3638 (0.8180) | 0.0947 (0.1309) | 3.842x | 0.4532 (0.4641) | 0.4483 (0.4526) | 0.0635 (0.1387) |
| rf-AS1221 | 104 | 40 | 125 / 1594 | 0.4104 (0.9483) | 0.0982 (0.1693) | 4.179x | 0.4478 (0.4610) | 0.4290 (0.4363) | 0.0502 (0.1029) |
| rf-AS6461 | 138 | 40 | 110 / 1553 | 1.070 (2.383) | 0.1274 (0.3251) | 8.398x | 1.401 (1.440) | 1.332 (1.347) | 0.0846 (0.3170) |
| zoo-GtsCe | 149 | 40 | 479.5 / 8690 | 0.9545 (1.930) | 0.2149 (0.2943) | 4.443x | 1.086 (1.106) | 0.9882 (0.9977) | 0.1147 (0.4099) |
| zoo-Colt | 153 | 40 | 303 / 2448 | 1.024 (2.067) | 0.1615 (0.2267) | 6.340x | 1.090 (1.110) | 0.9624 (0.9722) | 0.0770 (0.2564) |
| rf-AS3257 | 161 | 40 | 160 / 3452 | 1.338 (3.015) | 0.1981 (0.3835) | 6.754x | 1.768 (1.793) | 1.614 (1.624) | 0.1231 (0.8436) |
| zoo-Cogentco | 197 | 40 | 426 / 3424 | 1.557 (3.254) | 0.3149 (0.3667) | 4.944x | 1.649 (1.692) | 1.514 (1.530) | 0.1225 (0.3536) |
| rf-AS1239 | 315 | 40 | 118 / 7711 | 6.094 (13.02) | 0.4551 (1.693) | 13.39x | 7.921 (8.027) | 6.653 (6.705) | 0.3206 (0.8269) |
| all | 11-327 | 1480 | 59 / 8690 | 0.0150 (2.989) | 0.0355 (0.3137) | 0.4222x | 0.2276 (7.871) | 0.2454 (6.630) | 0.0339 (0.2662) |

## By kind of arc change (all networks)

*remove* = link failure (two arcs), *add* = repair (two arcs), *increase* / *decrease* = one arc's cost, *none* = the new cost equals the old one. Milliseconds, median (p90). The last two columns count events where DynDijkstra was wrong (long-lived / fresh instances).

| arc change | events | NK DynAPSP | DynAPSP rebuilt events | ours update | ratio | NK APSP from scratch | ours compute | NK DynDijkstra (reference) | DynDijkstra wrong events | DynDijkstra-fresh wrong events |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| add | 259 | 0.0052 (0.0191) | 0 | 0.0381 (0.3278) | 0.1378x | 0.2245 (7.934) | 0.2461 (6.654) | 0.0341 (0.2385) | 64 | 1 |
| decrease | 480 | 0.0029 (0.0132) | 0 | 0.0314 (0.2879) | 0.0916x | 0.2206 (7.790) | 0.2453 (6.609) | 0.0312 (0.2430) | 115 | 7 |
| increase | 480 | 0.4847 (11.98) | 480 | 0.0331 (0.2932) | 14.64x | 0.2380 (7.890) | 0.2489 (6.633) | 0.0330 (0.2728) | 129 | 32 |
| none | 2 | 0.0000 (0.0000) | 0 | 0.0015 (0.0015) | 0.0000x | 0.0068 (0.0070) | 0.0122 (0.0122) | 0.0001 (0.0001) | 0 | 0 |
| remove | 259 | 0.4735 (11.95) | 259 | 0.0452 (0.4003) | 10.48x | 0.2281 (7.871) | 0.2440 (6.642) | 0.0445 (0.3265) | 67 | 12 |

## Limits

- Distances only. NetworKit is not asked for next hops; our update and compute times include them.
- NetworKit runs in a Linux container (Docker Desktop's VM), our code on the host: same CPU, different operating systems.
- NetworKit is driven from Python, its own interface. DynAPSP is one call per arc or per rebuild; DynDijkstra pays one Python call per source.
- DynAPSP cannot handle failures or cost increases; its times for those events are rebuild times, not update times.
- Our `routing::update_in_place` rebuilds the arc list from the `Network` and finds the changed arcs itself; NetworKit is handed the changed arcs.
- One thread on both sides (NetworKit is set to one thread; our code is single-threaded).

