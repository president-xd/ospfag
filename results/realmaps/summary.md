Each map is used with three filter placements (policy, planted, random) and two seeds (where the enterprise parts sit). Vulnerability probabilities are EPSS scores of real CVEs matched to each service (see `crates/ingest/README.md`). Rocketfuel costs are inferred OSPF weights; Topology Zoo costs are great-circle distances.

| Dataset | Map | Routers | Links | Networks | Goals | First reached at C0 / C1 / C2 / C3 / C4 / never | Cheaper with a lie (C3 < C2) | Cheaper at C4 (C4 < C3) | Ladder (median s) | What-if fail / lie / prefix (median ms) | Speed-up fail / lie / prefix (median) | Exact |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rocketfuel | AS3967 | 79 | 147 | 6 | 36 | 24 / 6 / 0 / 0 / 0 / 6 | 3 | 5 | 0.77 | 1.03 / 1.40 / 0.46 | 20x / 20x / 48x | 72 of 72 |
| rocketfuel | AS1755 | 87 | 161 | 6 | 36 | 30 / 0 / 0 / 0 / 0 / 6 | 1 | 8 | 0.51 | 0.93 / 0.79 / 0.43 | 24x / 26x / 45x | 72 of 72 |
| rocketfuel | AS1221 | 104 | 151 | 6 | 36 | 18 / 9 / 0 / 0 / 0 / 9 | 2 | 3 | 0.72 | 1.02 / 0.93 / 0.45 | 29x / 30x / 49x | 72 of 72 |
| rocketfuel | AS6461 | 138 | 372 | 6 | 36 | 24 / 9 / 0 / 0 / 0 / 3 | 5 | 13 | 4.39 | 2.30 / 3.16 / 0.87 | 27x / 23x / 66x | 72 of 72 |
| rocketfuel | AS3257 | 161 | 328 | 6 | 36 | 21 / 12 / 0 / 0 / 0 / 3 | 5 | 16 | 4.98 | 3.14 / 4.50 / 1.07 | 31x / 17x / 72x | 72 of 72 |
| rocketfuel | AS1239 | 315 | 972 | 6 | 36 | 24 / 3 / 0 / 0 / 0 / 9 | 5 | 9 | 42.52 | 9.65 / 12.11 / 3.19 | 28x / 42x / 105x | 72 of 72 |
| zoo | Abilene | 11 | 14 | 6 | 36 | 27 / 3 / 0 / 0 / 0 / 6 | 0 | 3 | 0.03 | 0.16 / 0.15 / 0.15 | 14x / 11x / 16x | 72 of 72 |
| zoo | Aarnet | 19 | 24 | 6 | 36 | 21 / 9 / 0 / 0 / 3 / 3 | 5 | 9 | 0.04 | 0.20 / 0.21 / 0.18 | 11x / 10x / 13x | 72 of 72 |
| zoo | AttMpls | 25 | 56 | 6 | 36 | 27 / 6 / 0 / 0 / 0 / 3 | 2 | 5 | 0.04 | 0.10 / 0.17 / 0.14 | 20x / 17x / 18x | 72 of 72 |
| zoo | Geant2010 | 37 | 56 | 6 | 36 | 18 / 6 / 0 / 0 / 3 / 9 | 3 | 11 | 0.07 | 0.22 / 0.25 / 0.19 | 19x / 20x / 23x | 72 of 72 |
| zoo | Bellcanada | 48 | 64 | 6 | 36 | 21 / 9 / 0 / 0 / 0 / 6 | 8 | 14 | 0.20 | 0.56 / 0.56 / 0.28 | 22x / 18x / 32x | 72 of 72 |
| zoo | Surfnet | 50 | 68 | 6 | 36 | 24 / 6 / 0 / 0 / 0 / 6 | 0 | 10 | 0.18 | 0.43 / 0.41 / 0.24 | 14x / 18x / 30x | 72 of 72 |
| zoo | Uninett2010 | 74 | 101 | 6 | 36 | 27 / 3 / 0 / 0 / 0 / 6 | 6 | 8 | 0.36 | 0.66 / 0.80 / 0.33 | 20x / 17x / 43x | 72 of 72 |
| zoo | GtsCe | 149 | 193 | 6 | 36 | 27 / 3 / 0 / 0 / 0 / 6 | 3 | 10 | 2.08 | 2.24 / 2.80 / 0.71 | 28x / 16x / 79x | 72 of 72 |
| zoo | Colt | 153 | 177 | 6 | 36 | 13 / 5 / 0 / 0 / 0 / 18 | 3 | 11 | 2.96 | 2.93 / 3.77 / 0.94 | 27x / 17x / 71x | 72 of 72 |
| zoo | Cogentco | 197 | 243 | 6 | 36 | 15 / 12 / 0 / 0 / 0 / 9 | 0 | 7 | 5.76 | 5.61 / 5.55 / 1.21 | 23x / 26x / 71x | 72 of 72 |

Over all 96 networks and 576 goals: 6 goals are first reached only with local re-route or a lie (C2 to C4); C4 adds something for 148 goals (148 of them through a prefix lie).
Exactness: 1152 of 1152 checked what-ifs equal a full recomputation. Full recomputation was faster in 0 of them.
