# BL4: NetworKit dynamic shortest paths vs. our incremental SPF

Written by `bl-networkit bench` on 2026-11-29 18:13 UTC. NetworKit 11.3 on Python 3.12.16 (numpy 2.5.5), in Docker image `ospfag-networkit:1` (image id `sha256:c424004cf12a1eee2de5a10e6f7ccc0f60259c0319c1149d39d3eb4156867ce5`), base image `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`. Pinned packages: networkit==11.3, numpy==2.5.5, scipy==1.18.1, tabulate==0.10.0. NetworKit threads: 1. CPU: 13th Gen Intel(R) Core(TM) i5-13420H. Our side: `ospfag::routing` in a release build, one thread, on the host (windows).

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
- **DynDijkstra**: one instance per source router, kept through the whole event sequence. Every event goes to `updateBatch` of every instance: a failure as two `EDGE_REMOVAL`s, a repair as two `EDGE_ADDITION`s, a cost change as `EDGE_WEIGHT_UPDATE` with the new weight (its code reads the event weight as the new weight; the probe shows that `EDGE_WEIGHT_INCREMENT` gives wrong distances). It accepts every event type we use. Its Python constructor always keeps predecessor lists and path counts. The time is a Python loop over the instances, one call per source; the same loop with empty batches takes 0.0206 ms (median over networks). *DynDijkstra-fresh* (correctness only, not timed): new instances built on the graph just before the event, then given the event.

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
| enterprise, 4 access | 11 | 38 | 3 | 60 | 0.0010 (0.0021) | 0.0049 (0.0070) | 0.2075x | 60 | 0.0081 (0.0097) | 0.0054 (0.0081) | 1.516x |
| enterprise, 8 access | 17 | 62 | 3 | 60 | 0.0014 (0.0025) | 0.0083 (0.0113) | 0.1739x | 60 | 0.0202 (0.0239) | 0.0093 (0.0135) | 2.168x |
| enterprise, 16 access | 27 | 102 | 3 | 60 | 0.0021 (0.0041) | 0.0146 (0.0190) | 0.1413x | 60 | 0.0529 (0.0565) | 0.0155 (0.0241) | 3.411x |
| enterprise, 32 access | 47 | 182 | 3 | 60 | 0.0029 (0.0049) | 0.0210 (0.0424) | 0.1378x | 60 | 0.2089 (0.2218) | 0.0252 (0.0502) | 8.289x |
| enterprise, 64 access | 87 | 342 | 3 | 60 | 0.0048 (0.0101) | 0.0760 (0.1093) | 0.0628x | 60 | 0.7531 (0.7699) | 0.0892 (0.1176) | 8.443x |
| enterprise, 128 access | 167 | 662 | 3 | 60 | 0.0095 (0.0184) | 0.2092 (0.3139) | 0.0455x | 60 | 2.905 (2.940) | 0.2329 (0.3547) | 12.47x |
| enterprise, 256 access | 327 | 1302 | 3 | 60 | 0.0222 (0.0402) | 0.3128 (0.9936) | 0.0710x | 60 | 11.55 (11.65) | 0.3468 (1.082) | 33.29x |
| zoo-Abilene | 11 | 28 | 1 | 20 | 0.0010 (0.0018) | 0.0046 (0.0055) | 0.2249x | 20 | 0.0073 (0.0080) | 0.0046 (0.0061) | 1.561x |
| zoo-Aarnet | 19 | 48 | 1 | 19 | 0.0016 (0.0032) | 0.0090 (0.0111) | 0.1751x | 19 | 0.0224 (0.0265) | 0.0093 (0.0144) | 2.406x |
| zoo-AttMpls | 25 | 112 | 1 | 20 | 0.0023 (0.0031) | 0.0129 (0.0182) | 0.1798x | 20 | 0.0483 (0.0515) | 0.0154 (0.0242) | 3.138x |
| zoo-Geant2010 | 37 | 112 | 1 | 20 | 0.0026 (0.0049) | 0.0225 (0.0287) | 0.1158x | 20 | 0.1009 (0.1088) | 0.0248 (0.0352) | 4.068x |
| zoo-Bellcanada | 48 | 128 | 1 | 20 | 0.0031 (0.0054) | 0.0292 (0.0390) | 0.1056x | 20 | 0.1818 (0.1930) | 0.0299 (0.0447) | 6.081x |
| zoo-Surfnet | 50 | 136 | 1 | 20 | 0.0035 (0.0050) | 0.0335 (0.0420) | 0.1036x | 20 | 0.2100 (0.2234) | 0.0351 (0.0468) | 5.982x |
| zoo-Uninett2010 | 74 | 202 | 1 | 20 | 0.0041 (0.0077) | 0.0681 (0.0970) | 0.0607x | 20 | 0.4501 (0.4714) | 0.0728 (0.1007) | 6.179x |
| rf-AS3967 | 79 | 294 | 1 | 20 | 0.0052 (0.0102) | 0.0931 (0.1293) | 0.0554x | 20 | 0.6139 (0.6407) | 0.0958 (0.1541) | 6.405x |
| rf-AS1755 | 87 | 322 | 1 | 20 | 0.0059 (0.0076) | 0.0915 (0.1200) | 0.0643x | 20 | 0.7810 (0.8021) | 0.1031 (0.1297) | 7.575x |
| rf-AS1221 | 104 | 302 | 1 | 20 | 0.0046 (0.0095) | 0.0960 (0.1531) | 0.0484x | 20 | 0.9049 (0.9262) | 0.1004 (0.1818) | 9.013x |
| rf-AS6461 | 138 | 744 | 1 | 20 | 0.0077 (0.0139) | 0.1293 (0.3342) | 0.0596x | 20 | 2.261 (2.306) | 0.1358 (0.3582) | 16.65x |
| zoo-GtsCe | 149 | 386 | 1 | 20 | 0.0111 (0.0222) | 0.2137 (0.2951) | 0.0519x | 20 | 1.864 (1.874) | 0.2223 (0.4058) | 8.385x |
| zoo-Colt | 153 | 354 | 1 | 20 | 0.0093 (0.0143) | 0.1585 (0.2270) | 0.0588x | 20 | 1.987 (2.000) | 0.1821 (0.2593) | 10.91x |
| rf-AS3257 | 161 | 656 | 1 | 20 | 0.0133 (0.0285) | 0.1815 (0.3477) | 0.0734x | 20 | 2.600 (2.925) | 0.2276 (0.4163) | 11.42x |
| zoo-Cogentco | 197 | 486 | 1 | 20 | 0.0135 (0.0223) | 0.3188 (0.3416) | 0.0424x | 20 | 3.121 (3.154) | 0.3231 (0.3915) | 9.659x |
| rf-AS1239 | 315 | 1944 | 1 | 20 | 0.0180 (0.0451) | 0.4519 (1.621) | 0.0398x | 20 | 12.49 (12.55) | 0.4812 (1.751) | 25.96x |
| all | 11-327 | 202 | 37 | 739 | 0.0036 (0.0181) | 0.0347 (0.3132) | 0.1039x | 739 | 0.4504 (11.45) | 0.0379 (0.3274) | 11.88x |

All events of the set together, with the from-scratch times. *NK DynAPSP* = its time for every event (update or rebuild). DynDijkstra gives wrong distances (see Correctness); its column is for reference only.

| set | routers | events | changed distances per event (median / max) | NK DynAPSP | ours update | ratio | NK APSP from scratch | ours compute | NK DynDijkstra (reference) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| enterprise, 4 access | 11 | 120 | 10 / 36 | 0.0058 (0.0091) | 0.0051 (0.0073) | 1.143x | 0.0043 (0.0054) | 0.0091 (0.0106) | 0.0048 (0.0072) |
| enterprise, 8 access | 17 | 120 | 16 / 49 | 0.0108 (0.0220) | 0.0085 (0.0127) | 1.265x | 0.0097 (0.0127) | 0.0171 (0.0204) | 0.0081 (0.0123) |
| enterprise, 16 access | 27 | 120 | 38 / 190 | 0.0264 (0.0557) | 0.0148 (0.0219) | 1.784x | 0.0282 (0.0341) | 0.0358 (0.0419) | 0.0128 (0.0252) |
| enterprise, 32 access | 47 | 120 | 46 / 205 | 0.1028 (0.2157) | 0.0228 (0.0463) | 4.511x | 0.1169 (0.1259) | 0.1247 (0.1331) | 0.0221 (0.0358) |
| enterprise, 64 access | 87 | 120 | 94.5 / 711 | 0.3713 (0.7623) | 0.0859 (0.1152) | 4.325x | 0.4681 (0.4840) | 0.5078 (0.5264) | 0.0454 (0.0932) |
| enterprise, 128 access | 167 | 120 | 166 / 2682 | 1.436 (2.932) | 0.2162 (0.3309) | 6.641x | 1.922 (1.960) | 1.916 (1.931) | 0.0919 (0.3961) |
| enterprise, 256 access | 327 | 120 | 326 / 6617 | 5.710 (11.62) | 0.3404 (1.039) | 16.78x | 8.131 (8.338) | 7.120 (7.268) | 0.2831 (0.8454) |
| zoo-Abilene | 11 | 40 | 11.5 / 26 | 0.0054 (0.0077) | 0.0046 (0.0059) | 1.184x | 0.0035 (0.0045) | 0.0068 (0.0078) | 0.0041 (0.0064) |
| zoo-Aarnet | 19 | 40 | 34 / 96 | 0.0050 (0.0231) | 0.0087 (0.0126) | 0.5775x | 0.0090 (0.0117) | 0.0127 (0.0148) | 0.0109 (0.0164) |
| zoo-AttMpls | 25 | 40 | 27.5 / 123 | 0.0241 (0.0505) | 0.0145 (0.0204) | 1.666x | 0.0264 (0.0320) | 0.0321 (0.0381) | 0.0143 (0.0328) |
| zoo-Geant2010 | 37 | 40 | 59.5 / 348 | 0.0510 (0.1026) | 0.0244 (0.0325) | 2.085x | 0.0637 (0.0707) | 0.0698 (0.0766) | 0.0223 (0.0361) |
| zoo-Bellcanada | 48 | 40 | 88 / 592 | 0.0849 (0.1884) | 0.0294 (0.0445) | 2.884x | 0.0731 (0.0809) | 0.0809 (0.0872) | 0.0259 (0.0373) |
| zoo-Surfnet | 50 | 40 | 122.5 / 296 | 0.1053 (0.2186) | 0.0341 (0.0466) | 3.088x | 0.1060 (0.1126) | 0.1079 (0.1143) | 0.0280 (0.0477) |
| zoo-Uninett2010 | 74 | 40 | 146 / 1313 | 0.2183 (0.4612) | 0.0711 (0.0995) | 3.070x | 0.2219 (0.2311) | 0.2462 (0.2549) | 0.0367 (0.0824) |
| rf-AS3967 | 79 | 40 | 98 / 1413 | 0.3005 (0.6321) | 0.0948 (0.1435) | 3.168x | 0.3469 (0.3550) | 0.3807 (0.3896) | 0.0509 (0.2188) |
| rf-AS1755 | 87 | 40 | 114 / 766 | 0.3515 (0.8002) | 0.0955 (0.1295) | 3.679x | 0.4363 (0.4444) | 0.4496 (0.4532) | 0.0634 (0.1333) |
| rf-AS1221 | 104 | 40 | 125 / 1594 | 0.3975 (0.9177) | 0.0988 (0.1762) | 4.023x | 0.4263 (0.4419) | 0.4302 (0.4398) | 0.0491 (0.1035) |
| rf-AS6461 | 138 | 40 | 110 / 1553 | 1.023 (2.291) | 0.1293 (0.3407) | 7.918x | 1.332 (1.385) | 1.339 (1.347) | 0.0832 (0.3110) |
| zoo-GtsCe | 149 | 40 | 479.5 / 8690 | 0.9354 (1.872) | 0.2185 (0.3013) | 4.281x | 1.051 (1.077) | 0.9882 (1.000) | 0.1380 (0.4640) |
| zoo-Colt | 153 | 40 | 303 / 2448 | 0.9896 (1.995) | 0.1643 (0.2593) | 6.023x | 1.040 (1.059) | 0.9663 (0.9767) | 0.0769 (0.2475) |
| rf-AS3257 | 161 | 40 | 160 / 3452 | 1.288 (2.906) | 0.2060 (0.3753) | 6.254x | 1.725 (1.753) | 1.617 (1.623) | 0.1460 (0.9133) |
| zoo-Cogentco | 197 | 40 | 426 / 3424 | 1.534 (3.141) | 0.3218 (0.3758) | 4.766x | 1.594 (1.634) | 1.514 (1.526) | 0.1593 (0.3876) |
| rf-AS1239 | 315 | 40 | 118 / 7711 | 5.929 (12.52) | 0.4785 (1.751) | 12.39x | 7.641 (7.765) | 6.698 (6.751) | 0.3553 (0.8473) |
| all | 11-327 | 1480 | 59 / 8690 | 0.0166 (2.890) | 0.0362 (0.3206) | 0.4593x | 0.2219 (7.564) | 0.2462 (6.687) | 0.0333 (0.2840) |

## By kind of arc change (all networks)

*remove* = link failure (two arcs), *add* = repair (two arcs), *increase* / *decrease* = one arc's cost, *none* = the new cost equals the old one. Milliseconds, median (p90). The last two columns count events where DynDijkstra was wrong (long-lived / fresh instances).

| arc change | events | NK DynAPSP | DynAPSP rebuilt events | ours update | ratio | NK APSP from scratch | ours compute | NK DynDijkstra (reference) | DynDijkstra wrong events | DynDijkstra-fresh wrong events |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| add | 259 | 0.0051 (0.0213) | 0 | 0.0393 (0.3362) | 0.1298x | 0.2152 (7.576) | 0.2477 (6.679) | 0.0333 (0.2670) | 64 | 1 |
| decrease | 480 | 0.0029 (0.0138) | 0 | 0.0324 (0.2962) | 0.0900x | 0.2154 (7.617) | 0.2445 (6.676) | 0.0302 (0.2596) | 115 | 7 |
| increase | 480 | 0.4511 (11.45) | 480 | 0.0338 (0.3046) | 13.34x | 0.2279 (7.562) | 0.2496 (6.689) | 0.0333 (0.2904) | 129 | 32 |
| none | 2 | 0.0000 (0.0000) | 0 | 0.0015 (0.0016) | 0.0000x | 0.0072 (0.0072) | 0.0122 (0.0122) | 0.0001 (0.0001) | 0 | 0 |
| remove | 259 | 0.4458 (11.45) | 259 | 0.0456 (0.4058) | 9.777x | 0.2235 (7.585) | 0.2465 (6.690) | 0.0430 (0.3365) | 67 | 12 |

## Limits

- Distances only. NetworKit is not asked for next hops; our update and compute times include them.
- NetworKit runs in a Linux container (Docker Desktop's VM), our code on the host: same CPU, different operating systems.
- NetworKit is driven from Python, its own interface. DynAPSP is one call per arc or per rebuild; DynDijkstra pays one Python call per source.
- DynAPSP cannot handle failures or cost increases; its times for those events are rebuild times, not update times.
- Our `routing::update_in_place` rebuilds the arc list from the `Network` and finds the changed arcs itself; NetworKit is handed the changed arcs.
- One thread on both sides (NetworKit is set to one thread; our code is single-threaded).

