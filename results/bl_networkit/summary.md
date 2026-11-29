# BL4: NetworKit dynamic shortest paths vs. our incremental SPF

Written by `bl-networkit bench` on 2026-11-29 03:21 UTC. NetworKit 11.3 on Python 3.12.16 (numpy 2.5.5), in Docker image `ospfag-networkit:1` (image id `sha256:a1ed983b1fa56952a596752d4eec2a9376b9bd2bb9575fba044ceadfb87cba6e`), base image `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`. Pinned packages: networkit==11.3, numpy==2.5.5, scipy==1.18.1, tabulate==0.10.0. NetworKit threads: 1. CPU: 13th Gen Intel(R) Core(TM) i5-13420H. Our side: `ospfag::routing` in a release build, one thread, on the host (windows).

**The machine was shared with other experiments while this ran (Docker containers for the router lab, MulVAL, Batfish), so times may be noisy. Final numbers should come from a rerun on an idle machine:** `CARGO_TARGET_DIR=target/bl-networkit cargo run --release -p bl-networkit -- bench`.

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
- **DynDijkstra**: one instance per source router, kept through the whole event sequence. Every event goes to `updateBatch` of every instance: a failure as two `EDGE_REMOVAL`s, a repair as two `EDGE_ADDITION`s, a cost change as `EDGE_WEIGHT_UPDATE` with the new weight (its code reads the event weight as the new weight; the probe shows that `EDGE_WEIGHT_INCREMENT` gives wrong distances). It accepts every event type we use. Its Python constructor always keeps predecessor lists and path counts. The time is a Python loop over the instances, one call per source; the same loop with empty batches takes 0.0283 ms (median over networks). *DynDijkstra-fresh* (correctness only, not timed): new instances built on the graph just before the event, then given the event.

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
| enterprise, 4 access | 11 | 38 | 3 | 60 | 0.0014 (0.0029) | 0.0092 (0.0141) | 0.1544x | 60 | 0.0119 (0.0145) | 0.0091 (0.0150) | 1.301x |
| enterprise, 8 access | 17 | 62 | 3 | 60 | 0.0023 (0.0042) | 0.0172 (0.0286) | 0.1327x | 60 | 0.0295 (0.0384) | 0.0203 (0.0331) | 1.457x |
| enterprise, 16 access | 27 | 102 | 3 | 60 | 0.0032 (0.0074) | 0.0386 (0.0626) | 0.0831x | 60 | 0.0797 (0.0956) | 0.0362 (0.0730) | 2.202x |
| enterprise, 32 access | 47 | 182 | 3 | 60 | 0.0042 (0.0072) | 0.0430 (0.1877) | 0.0988x | 60 | 0.2889 (0.3188) | 0.0451 (0.1914) | 6.399x |
| enterprise, 64 access | 87 | 342 | 3 | 60 | 0.0082 (0.0151) | 0.2461 (0.5708) | 0.0333x | 60 | 1.044 (1.090) | 0.2701 (0.5974) | 3.865x |
| enterprise, 128 access | 167 | 662 | 3 | 60 | 0.0165 (0.0274) | 0.8847 (2.291) | 0.0186x | 60 | 4.159 (4.301) | 0.9771 (2.323) | 4.257x |
| enterprise, 256 access | 327 | 1302 | 3 | 60 | 0.0339 (0.0561) | 0.5639 (9.354) | 0.0601x | 60 | 16.73 (18.70) | 0.5776 (9.447) | 28.97x |
| zoo-Abilene | 11 | 28 | 1 | 20 | 0.0015 (0.0028) | 0.0053 (0.0073) | 0.2778x | 20 | 0.0102 (0.0117) | 0.0051 (0.0074) | 1.993x |
| zoo-Aarnet | 19 | 48 | 1 | 19 | 0.0021 (0.0046) | 0.0189 (0.0293) | 0.1125x | 19 | 0.0293 (0.0359) | 0.0202 (0.0348) | 1.448x |
| zoo-AttMpls | 25 | 112 | 1 | 20 | 0.0036 (0.0054) | 0.0220 (0.0349) | 0.1656x | 20 | 0.0761 (0.0830) | 0.0257 (0.0339) | 2.959x |
| zoo-Geant2010 | 37 | 112 | 1 | 20 | 0.0037 (0.0067) | 0.0488 (0.0778) | 0.0760x | 20 | 0.1368 (0.1449) | 0.0567 (0.0779) | 2.413x |
| zoo-Bellcanada | 48 | 128 | 1 | 20 | 0.0038 (0.0079) | 0.0644 (0.0890) | 0.0589x | 20 | 0.2545 (0.2623) | 0.0655 (0.0940) | 3.886x |
| zoo-Surfnet | 50 | 136 | 1 | 20 | 0.0050 (0.0082) | 0.0949 (0.1592) | 0.0530x | 20 | 0.2970 (0.3204) | 0.1029 (0.1508) | 2.886x |
| zoo-Uninett2010 | 74 | 202 | 1 | 20 | 0.0066 (0.0111) | 0.2328 (0.4579) | 0.0283x | 20 | 0.6418 (0.6663) | 0.2491 (0.4257) | 2.577x |
| rf-AS3967 | 79 | 294 | 1 | 20 | 0.0080 (0.0154) | 0.2336 (0.4349) | 0.0341x | 20 | 0.8807 (0.9428) | 0.2384 (0.4365) | 3.693x |
| rf-AS1755 | 87 | 322 | 1 | 20 | 0.0108 (0.0169) | 0.2589 (0.4611) | 0.0419x | 20 | 1.090 (1.131) | 0.2928 (0.4842) | 3.724x |
| rf-AS1221 | 104 | 302 | 1 | 20 | 0.0077 (0.0174) | 0.2740 (0.4985) | 0.0283x | 20 | 1.255 (1.298) | 0.3299 (0.4967) | 3.804x |
| rf-AS6461 | 138 | 744 | 1 | 20 | 0.0158 (0.0229) | 0.3059 (1.153) | 0.0516x | 20 | 3.165 (3.344) | 0.4388 (1.119) | 7.212x |
| zoo-GtsCe | 149 | 386 | 1 | 20 | 0.0164 (0.0317) | 0.9290 (1.167) | 0.0176x | 20 | 2.597 (2.727) | 0.9723 (1.157) | 2.671x |
| zoo-Colt | 153 | 354 | 1 | 20 | 0.0173 (0.0231) | 0.4734 (1.232) | 0.0366x | 20 | 2.897 (3.303) | 0.4739 (1.255) | 6.112x |
| rf-AS3257 | 161 | 656 | 1 | 20 | 0.0202 (0.0433) | 0.5818 (1.682) | 0.0347x | 20 | 4.134 (5.498) | 0.8809 (1.750) | 4.693x |
| zoo-Cogentco | 197 | 486 | 1 | 20 | 0.0221 (0.0335) | 1.598 (1.894) | 0.0138x | 20 | 4.469 (4.973) | 1.611 (1.981) | 2.775x |
| rf-AS1239 | 315 | 1944 | 1 | 20 | 0.0245 (0.0499) | 1.022 (6.088) | 0.0240x | 20 | 17.92 (18.81) | 1.357 (6.020) | 13.20x |
| all | 11-327 | 202 | 37 | 739 | 0.0057 (0.0271) | 0.0762 (1.579) | 0.0750x | 739 | 0.6430 (16.25) | 0.0805 (1.578) | 7.987x |

All events of the set together, with the from-scratch times. *NK DynAPSP* = its time for every event (update or rebuild). DynDijkstra gives wrong distances (see Correctness); its column is for reference only.

| set | routers | events | changed distances per event (median / max) | NK DynAPSP | ours update | ratio | NK APSP from scratch | ours compute | NK DynDijkstra (reference) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| enterprise, 4 access | 11 | 120 | 10 / 36 | 0.0085 (0.0134) | 0.0091 (0.0147) | 0.9285x | 0.0061 (0.0080) | 0.0085 (0.0118) | 0.0068 (0.0102) |
| enterprise, 8 access | 17 | 120 | 16 / 49 | 0.0160 (0.0360) | 0.0193 (0.0307) | 0.8285x | 0.0146 (0.0213) | 0.0214 (0.0239) | 0.0122 (0.0197) |
| enterprise, 16 access | 27 | 120 | 38 / 190 | 0.0365 (0.0885) | 0.0374 (0.0711) | 0.9761x | 0.0438 (0.0566) | 0.0452 (0.0601) | 0.0201 (0.0360) |
| enterprise, 32 access | 47 | 120 | 46 / 205 | 0.1411 (0.3063) | 0.0436 (0.1904) | 3.237x | 0.1642 (0.1782) | 0.1460 (0.2488) | 0.0316 (0.0511) |
| enterprise, 64 access | 87 | 120 | 94.5 / 711 | 0.5119 (1.080) | 0.2547 (0.5828) | 2.010x | 0.6506 (0.7103) | 0.5838 (0.6651) | 0.0706 (0.1582) |
| enterprise, 128 access | 167 | 120 | 166 / 2682 | 1.960 (4.242) | 0.9397 (2.323) | 2.085x | 2.685 (2.827) | 2.252 (2.429) | 0.1535 (0.5481) |
| enterprise, 256 access | 327 | 120 | 326 / 6617 | 7.920 (17.61) | 0.5776 (9.447) | 13.71x | 11.81 (12.62) | 8.955 (9.501) | 0.4218 (1.157) |
| zoo-Abilene | 11 | 40 | 11.5 / 26 | 0.0076 (0.0114) | 0.0051 (0.0074) | 1.492x | 0.0048 (0.0063) | 0.0048 (0.0051) | 0.0061 (0.0090) |
| zoo-Aarnet | 19 | 40 | 34 / 96 | 0.0059 (0.0334) | 0.0194 (0.0299) | 0.3022x | 0.0123 (0.0160) | 0.0181 (0.0205) | 0.0143 (0.0209) |
| zoo-AttMpls | 25 | 40 | 27.5 / 123 | 0.0364 (0.0808) | 0.0223 (0.0347) | 1.631x | 0.0423 (0.0502) | 0.0282 (0.0332) | 0.0210 (0.0507) |
| zoo-Geant2010 | 37 | 40 | 59.5 / 348 | 0.0670 (0.1404) | 0.0511 (0.0779) | 1.311x | 0.0922 (0.1041) | 0.0630 (0.0735) | 0.0309 (0.0514) |
| zoo-Bellcanada | 48 | 40 | 88 / 592 | 0.1146 (0.2591) | 0.0644 (0.0929) | 1.779x | 0.0990 (0.1098) | 0.0754 (0.0828) | 0.0356 (0.0503) |
| zoo-Surfnet | 50 | 40 | 122.5 / 296 | 0.1472 (0.3042) | 0.0990 (0.1538) | 1.486x | 0.1482 (0.1585) | 0.1376 (0.1526) | 0.0409 (0.0691) |
| zoo-Uninett2010 | 74 | 40 | 146 / 1313 | 0.3043 (0.6589) | 0.2410 (0.4579) | 1.262x | 0.3093 (0.3309) | 0.3591 (0.4600) | 0.0559 (0.1150) |
| rf-AS3967 | 79 | 40 | 98 / 1413 | 0.4290 (0.9057) | 0.2384 (0.4365) | 1.799x | 0.4869 (0.5237) | 0.4174 (0.4255) | 0.0865 (0.3203) |
| rf-AS1755 | 87 | 40 | 114 / 766 | 0.4887 (1.120) | 0.2711 (0.4842) | 1.803x | 0.6162 (0.7055) | 0.5090 (0.5222) | 0.1002 (0.2269) |
| rf-AS1221 | 104 | 40 | 125 / 1594 | 0.5129 (1.286) | 0.3004 (0.4985) | 1.707x | 0.6038 (0.6292) | 0.4610 (0.4974) | 0.0760 (0.1462) |
| rf-AS6461 | 138 | 40 | 110 / 1553 | 1.410 (3.274) | 0.3080 (1.153) | 4.580x | 1.886 (2.035) | 1.528 (1.669) | 0.1343 (0.4615) |
| zoo-GtsCe | 149 | 40 | 479.5 / 8690 | 1.254 (2.680) | 0.9421 (1.167) | 1.331x | 1.459 (1.522) | 1.130 (1.178) | 0.1705 (0.6506) |
| zoo-Colt | 153 | 40 | 303 / 2448 | 1.390 (3.028) | 0.4734 (1.247) | 2.936x | 1.457 (1.587) | 1.121 (1.152) | 0.1452 (0.4399) |
| rf-AS3257 | 161 | 40 | 160 / 3452 | 1.770 (5.058) | 0.7362 (1.750) | 2.404x | 2.510 (3.538) | 1.907 (1.936) | 0.3003 (1.381) |
| zoo-Cogentco | 197 | 40 | 426 / 3424 | 2.146 (4.682) | 1.599 (1.981) | 1.342x | 2.244 (2.416) | 1.791 (1.900) | 0.2043 (0.5042) |
| rf-AS1239 | 315 | 40 | 118 / 7711 | 8.369 (18.45) | 1.139 (6.088) | 7.346x | 10.98 (11.37) | 7.977 (8.675) | 0.4720 (1.108) |
| all | 11-327 | 1480 | 59 / 8690 | 0.0243 (4.112) | 0.0776 (1.549) | 0.3126x | 0.3093 (10.76) | 0.3591 (7.861) | 0.0498 (0.4114) |

## By kind of arc change (all networks)

*remove* = link failure (two arcs), *add* = repair (two arcs), *increase* / *decrease* = one arc's cost, *none* = the new cost equals the old one. Milliseconds, median (p90). The last two columns count events where DynDijkstra was wrong (long-lived / fresh instances).

| arc change | events | NK DynAPSP | DynAPSP rebuilt events | ours update | ratio | NK APSP from scratch | ours compute | NK DynDijkstra (reference) | DynDijkstra wrong events | DynDijkstra-fresh wrong events |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| add | 259 | 0.0081 (0.0307) | 0 | 0.0986 (1.843) | 0.0820x | 0.3084 (10.72) | 0.3720 (7.917) | 0.0498 (0.3874) | 64 | 1 |
| decrease | 480 | 0.0043 (0.0227) | 0 | 0.0619 (1.153) | 0.0699x | 0.2912 (10.75) | 0.3684 (7.764) | 0.0442 (0.3673) | 115 | 7 |
| increase | 480 | 0.6455 (16.05) | 480 | 0.0629 (1.257) | 10.27x | 0.3188 (10.69) | 0.3872 (7.861) | 0.0478 (0.4414) | 129 | 32 |
| none | 2 | 0.0000 (0.0000) | 0 | 0.0030 (0.0032) | 0.0000x | 0.0104 (0.0110) | 0.0169 (0.0170) | 0.0001 (0.0001) | 0 | 0 |
| remove | 259 | 0.6319 (16.40) | 259 | 0.1144 (1.829) | 5.524x | 0.3102 (10.85) | 0.3482 (7.910) | 0.0672 (0.4815) | 67 | 12 |

## Limits

- Distances only. NetworKit is not asked for next hops; our update and compute times include them.
- NetworKit runs in a Linux container (Docker Desktop's VM), our code on the host: same CPU, different operating systems.
- NetworKit is driven from Python, its own interface. DynAPSP is one call per arc or per rebuild; DynDijkstra pays one Python call per source.
- DynAPSP cannot handle failures or cost increases; its times for those events are rebuild times, not update times.
- Our `routing::update_in_place` rebuilds the arc list from the `Network` and finds the changed arcs itself; NetworKit is handed the changed arcs.
- One thread on both sides (NetworKit is set to one thread; our code is single-threaded).

