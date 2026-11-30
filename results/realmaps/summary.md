Each map is used with three filter placements (policy, planted, random) and two seeds (where the enterprise parts sit). Vulnerability probabilities are EPSS scores of real CVEs matched to each service (see `crates/ingest/README.md`). Rocketfuel costs are inferred OSPF weights; Topology Zoo costs are great-circle distances.

| Dataset | Map | Routers | Links | Networks | Goals | First reached at C0 / C1 / C2 / C3 / C4 / never | Cheaper with a lie (C3 < C2) | Cheaper at C4 (C4 < C3) | Ladder (median s) | What-if fail / lie / prefix / config (median ms) | Speed-up fail / lie / prefix / config (median) | Exact |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| rocketfuel | AS3967 | 79 | 147 | 6 | 36 | 24 / 6 / 0 / 0 / 0 / 6 | 3 | 7 | 0.40 | 0.49 / 0.66 / 0.26 / 0.08 | 27x / 22x / 46x / 76x | 96 of 96 |
| rocketfuel | AS1755 | 87 | 161 | 6 | 36 | 30 / 0 / 0 / 0 / 0 / 6 | 6 | 18 | 0.22 | 0.28 / 0.30 / 0.23 / 0.08 | 35x / 35x / 46x / 144x | 96 of 96 |
| rocketfuel | AS1221 | 104 | 151 | 6 | 36 | 18 / 9 / 0 / 0 / 0 / 9 | 6 | 7 | 0.37 | 0.41 / 0.46 / 0.31 / 0.08 | 43x / 32x / 47x / 114x | 96 of 96 |
| rocketfuel | AS6461 | 138 | 372 | 6 | 36 | 24 / 9 / 0 / 0 / 0 / 3 | 8 | 16 | 1.89 | 0.80 / 1.23 / 0.51 / 0.13 | 37x / 24x / 66x / 107x | 96 of 96 |
| rocketfuel | AS3257 | 161 | 328 | 6 | 36 | 21 / 12 / 0 / 0 / 0 / 3 | 6 | 18 | 1.97 | 0.82 / 1.49 / 0.58 / 0.18 | 62x / 22x / 72x / 226x | 96 of 96 |
| rocketfuel | AS1239 | 315 | 972 | 6 | 36 | 24 / 3 / 0 / 0 / 0 / 9 | 6 | 10 | 17.60 | 3.46 / 4.61 / 1.73 / 0.36 | 27x / 50x / 102x / 367x | 96 of 96 |
| zoo | Abilene | 11 | 14 | 6 | 36 | 27 / 3 / 0 / 0 / 0 / 6 | 3 | 6 | 0.02 | 0.08 / 0.10 / 0.09 / 0.04 | 13x / 12x / 14x / 28x | 96 of 96 |
| zoo | Aarnet | 19 | 24 | 6 | 36 | 21 / 9 / 0 / 0 / 3 / 3 | 7 | 10 | 0.02 | 0.10 / 0.12 / 0.09 / 0.04 | 12x / 10x / 15x / 24x | 96 of 96 |
| zoo | AttMpls | 25 | 56 | 6 | 36 | 27 / 6 / 0 / 0 / 0 / 3 | 4 | 7 | 0.03 | 0.06 / 0.09 / 0.09 / 0.04 | 24x / 18x / 18x / 34x | 96 of 96 |
| zoo | Geant2010 | 37 | 56 | 6 | 36 | 18 / 6 / 0 / 0 / 3 / 9 | 3 | 10 | 0.04 | 0.11 / 0.14 / 0.11 / 0.04 | 23x / 22x / 24x / 60x | 96 of 96 |
| zoo | Bellcanada | 48 | 64 | 6 | 36 | 21 / 9 / 0 / 0 / 0 / 6 | 11 | 16 | 0.11 | 0.29 / 0.28 / 0.16 / 0.05 | 21x / 19x / 29x / 73x | 96 of 96 |
| zoo | Surfnet | 50 | 68 | 6 | 36 | 24 / 6 / 0 / 0 / 0 / 6 | 0 | 14 | 0.08 | 0.22 / 0.21 / 0.13 / 0.05 | 18x / 20x / 31x / 36x | 96 of 96 |
| zoo | Uninett2010 | 74 | 101 | 6 | 36 | 27 / 3 / 0 / 0 / 0 / 6 | 10 | 15 | 0.18 | 0.29 / 0.36 / 0.20 / 0.06 | 25x / 25x / 37x / 88x | 96 of 96 |
| zoo | GtsCe | 149 | 193 | 6 | 36 | 27 / 3 / 0 / 0 / 0 / 6 | 3 | 13 | 0.91 | 0.72 / 1.10 / 0.39 / 0.13 | 53x / 22x / 63x / 189x | 96 of 96 |
| zoo | Colt | 153 | 177 | 6 | 36 | 13 / 5 / 0 / 0 / 0 / 18 | 3 | 14 | 1.28 | 0.91 / 1.64 / 0.53 / 0.14 | 41x / 26x / 74x / 95x | 96 of 96 |
| zoo | Cogentco | 197 | 243 | 6 | 36 | 15 / 12 / 0 / 0 / 0 / 9 | 2 | 9 | 2.41 | 1.96 / 1.93 / 0.70 / 0.19 | 22x / 31x / 76x / 271x | 96 of 96 |

Over all 96 networks and 576 goals: 6 goals are first reached only with local re-route or a lie (C2 to C4); C4 adds something for 196 goals (196 of them through a prefix lie).
Exactness: 1536 of 1536 checked what-ifs equal a full recomputation. Full recomputation was faster in 0 of them.
