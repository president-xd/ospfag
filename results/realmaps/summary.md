Each map is used with three filter placements (policy, planted, random) and two seeds (where the enterprise parts sit). Vulnerability probabilities are EPSS scores of real CVEs matched to each service (see `crates/ingest/README.md`). Rocketfuel costs are inferred OSPF weights; Topology Zoo costs are great-circle distances.

| Dataset | Map | Routers | Links | Networks | Goals | First reached at C0 / C1 / C2 / C3 / C4 / never | Cheaper with a lie (C3 < C2) | Cheaper at C4 (C4 < C3) | Ladder (median s) | What-if fail / lie / prefix / config (median ms) | Speed-up fail / lie / prefix / config (median) | Exact |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rocketfuel | AS3967 | 79 | 147 | 6 | 36 | 24 / 6 / 0 / 0 / 0 / 6 | 3 | 7 | 0.38 | 0.47 / 0.62 / 0.26 / 0.07 | 26x / 21x / 45x / 88x | 96 of 96 |
| rocketfuel | AS1755 | 87 | 161 | 6 | 36 | 30 / 0 / 0 / 0 / 0 / 6 | 6 | 18 | 0.22 | 0.27 / 0.29 / 0.22 / 0.07 | 38x / 33x / 44x / 151x | 96 of 96 |
| rocketfuel | AS1221 | 104 | 151 | 6 | 36 | 18 / 9 / 0 / 0 / 0 / 9 | 6 | 7 | 0.35 | 0.40 / 0.42 / 0.30 / 0.07 | 43x / 33x / 49x / 109x | 96 of 96 |
| rocketfuel | AS6461 | 138 | 372 | 6 | 36 | 24 / 9 / 0 / 0 / 0 / 3 | 8 | 16 | 1.72 | 0.81 / 1.21 / 0.49 / 0.12 | 37x / 25x / 66x / 117x | 96 of 96 |
| rocketfuel | AS3257 | 161 | 328 | 6 | 36 | 21 / 12 / 0 / 0 / 0 / 3 | 6 | 18 | 1.87 | 0.82 / 1.38 / 0.57 / 0.18 | 63x / 21x / 70x / 219x | 96 of 96 |
| rocketfuel | AS1239 | 315 | 972 | 6 | 36 | 24 / 3 / 0 / 0 / 0 / 9 | 6 | 10 | 16.30 | 3.09 / 3.85 / 1.63 / 0.34 | 27x / 53x / 98x / 410x | 96 of 96 |
| zoo | Abilene | 11 | 14 | 6 | 36 | 27 / 3 / 0 / 0 / 0 / 6 | 3 | 6 | 0.02 | 0.08 / 0.10 / 0.08 / 0.04 | 14x / 13x / 14x / 31x | 96 of 96 |
| zoo | Aarnet | 19 | 24 | 6 | 36 | 21 / 9 / 0 / 0 / 3 / 3 | 7 | 10 | 0.04 | 0.10 / 0.10 / 0.08 / 0.03 | 12x / 10x / 16x / 27x | 96 of 96 |
| zoo | AttMpls | 25 | 56 | 6 | 36 | 27 / 6 / 0 / 0 / 0 / 3 | 4 | 7 | 0.10 | 0.06 / 0.09 / 0.09 / 0.04 | 23x / 18x / 18x / 35x | 96 of 96 |
| zoo | Geant2010 | 37 | 56 | 6 | 36 | 18 / 6 / 0 / 0 / 3 / 9 | 3 | 10 | 0.19 | 0.10 / 0.12 / 0.11 / 0.03 | 24x / 22x / 26x / 63x | 96 of 96 |
| zoo | Bellcanada | 48 | 64 | 6 | 36 | 21 / 9 / 0 / 0 / 0 / 6 | 11 | 16 | 0.60 | 0.28 / 0.26 / 0.16 / 0.04 | 20x / 20x / 30x / 84x | 96 of 96 |
| zoo | Surfnet | 50 | 68 | 6 | 36 | 24 / 6 / 0 / 0 / 0 / 6 | 0 | 14 | 0.08 | 0.21 / 0.20 / 0.13 / 0.05 | 18x / 21x / 30x / 40x | 96 of 96 |
| zoo | Uninett2010 | 74 | 101 | 6 | 36 | 27 / 3 / 0 / 0 / 0 / 6 | 10 | 15 | 0.17 | 0.28 / 0.35 / 0.20 / 0.06 | 26x / 24x / 37x / 98x | 96 of 96 |
| zoo | GtsCe | 149 | 193 | 6 | 36 | 27 / 3 / 0 / 0 / 0 / 6 | 3 | 13 | 0.85 | 0.68 / 1.09 / 0.39 / 0.13 | 53x / 23x / 61x / 185x | 96 of 96 |
| zoo | Colt | 153 | 177 | 6 | 36 | 13 / 5 / 0 / 0 / 0 / 18 | 3 | 14 | 1.21 | 0.87 / 1.46 / 0.52 / 0.14 | 48x / 27x / 69x / 94x | 96 of 96 |
| zoo | Cogentco | 197 | 243 | 6 | 36 | 15 / 12 / 0 / 0 / 0 / 9 | 2 | 9 | 2.26 | 1.77 / 1.90 / 0.69 / 0.18 | 29x / 31x / 74x / 260x | 96 of 96 |

Over all 96 networks and 576 goals: 6 goals are first reached only with local re-route or a lie (C2 to C4); C4 adds something for 196 goals (196 of them through a prefix lie).
Exactness: 1536 of 1536 checked what-ifs equal a full recomputation. Full recomputation was faster in 0 of them.
