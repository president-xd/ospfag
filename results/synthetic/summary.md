Synthetic router graphs (`inputs/synthetic/INDEX.md`): Barabasi-Albert, Holme-Kim, grid mesh and Erdos-Renyi, about 50, 100 and 200 routers, two graph seeds each, link costs drawn from 1..20, with the enterprise parts of the real-map networks (filters planted, seed 1). Vulnerability probabilities are EPSS scores of real CVEs matched to each service.

| Dataset | Map | Routers | Links | Networks | Goals | First reached at C0 / C1 / C2 / C3 / C4 / never | Cheaper with a lie (C3 < C2) | Cheaper at C4 (C4 < C3) | Ladder (median s) | What-if fail / lie / prefix / config (median ms) | Speed-up fail / lie / prefix / config (median) | Exact |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| synthetic | er-n50-g1 | 49 | 100 | 1 | 6 | 3 / 1 / 0 / 0 / 0 / 2 | 0 | 1 | 0.07 | 0.14 / 0.27 / 0.11 / 0.06 | 33x / 14x / 32x / 103x | 16 of 16 |
| synthetic | grid-n50-g1 | 49 | 84 | 1 | 6 | 4 / 1 / 0 / 0 / 0 / 1 | 0 | 2 | 0.06 | 0.19 / 0.17 / 0.12 / 0.06 | 18x / 15x / 21x / 57x | 16 of 16 |
| synthetic | grid-n50-g2 | 49 | 84 | 1 | 6 | 4 / 2 / 0 / 0 / 0 / 0 | 1 | 2 | 0.07 | 0.18 / 0.17 / 0.16 / 0.08 | 26x / 20x / 26x / 54x | 16 of 16 |
| synthetic | ba-n50-g1 | 50 | 97 | 1 | 6 | 0 / 4 / 0 / 0 / 0 / 2 | 0 | 2 | 0.06 | 0.11 / 0.14 / 0.13 / 0.05 | 21x / 30x / 31x / 64x | 16 of 16 |
| synthetic | ba-n50-g2 | 50 | 97 | 1 | 6 | 3 / 2 / 0 / 0 / 0 / 1 | 2 | 3 | 0.16 | 0.14 / 0.25 / 0.16 / 0.04 | 24x / 37x / 46x / 48x | 16 of 16 |
| synthetic | er-n50-g2 | 50 | 114 | 1 | 6 | 3 / 0 / 0 / 1 / 0 / 2 | 0 | 2 | 0.10 | 0.16 / 0.27 / 0.13 / 0.09 | 29x / 42x / 44x / 57x | 16 of 16 |
| synthetic | hk-n50-g1 | 50 | 97 | 1 | 6 | 5 / 1 / 0 / 0 / 0 / 0 | 2 | 3 | 0.10 | 0.19 / 0.36 / 0.14 / 0.07 | 30x / 9x / 26x / 43x | 16 of 16 |
| synthetic | hk-n50-g2 | 50 | 97 | 1 | 6 | 5 / 0 / 0 / 0 / 0 / 1 | 0 | 3 | 0.14 | 0.41 / 0.38 / 0.15 / 0.05 | 12x / 18x / 30x / 92x | 16 of 16 |
| synthetic | er-n100-g2 | 95 | 185 | 1 | 6 | 5 / 0 / 0 / 0 / 0 / 1 | 0 | 4 | 0.42 | 0.41 / 0.55 / 0.30 / 0.11 | 39x / 28x / 49x / 151x | 16 of 16 |
| synthetic | er-n100-g1 | 97 | 182 | 1 | 6 | 4 / 2 / 0 / 0 / 0 / 0 | 1 | 3 | 0.52 | 0.58 / 0.66 / 0.31 / 0.12 | 35x / 35x / 51x / 142x | 16 of 16 |
| synthetic | ba-n100-g1 | 100 | 197 | 1 | 6 | 5 / 0 / 0 / 0 / 0 / 1 | 0 | 0 | 0.42 | 0.40 / 0.57 / 0.28 / 0.12 | 27x / 35x / 55x / 124x | 16 of 16 |
| synthetic | ba-n100-g2 | 100 | 197 | 1 | 6 | 5 / 1 / 0 / 0 / 0 / 0 | 1 | 3 | 0.59 | 0.49 / 0.51 / 0.27 / 0.07 | 41x / 40x / 44x / 162x | 16 of 16 |
| synthetic | grid-n100-g1 | 100 | 180 | 1 | 6 | 5 / 0 / 0 / 0 / 1 / 0 | 0 | 0 | 0.46 | 0.47 / 0.46 / 0.31 / 0.06 | 83x / 25x / 69x / 159x | 16 of 16 |
| synthetic | grid-n100-g2 | 100 | 180 | 1 | 6 | 5 / 0 / 0 / 0 / 0 / 1 | 1 | 1 | 0.77 | 0.82 / 1.20 / 0.39 / 0.09 | 19x / 26x / 54x / 114x | 16 of 16 |
| synthetic | hk-n100-g1 | 100 | 197 | 1 | 6 | 2 / 2 / 0 / 0 / 0 / 2 | 0 | 3 | 0.39 | 0.37 / 0.49 / 0.30 / 0.15 | 35x / 85x / 60x / 53x | 16 of 16 |
| synthetic | hk-n100-g2 | 100 | 197 | 1 | 6 | 2 / 2 / 0 / 0 / 0 / 2 | 1 | 3 | 0.53 | 0.33 / 0.61 / 0.36 / 0.19 | 134x / 33x / 54x / 199x | 16 of 16 |
| synthetic | grid-n200-g1 | 196 | 364 | 1 | 6 | 5 / 1 / 0 / 0 / 0 / 0 | 1 | 2 | 4.06 | 1.89 / 2.39 / 0.87 / 0.25 | 31x / 63x / 108x / 177x | 16 of 16 |
| synthetic | grid-n200-g2 | 196 | 364 | 1 | 6 | 4 / 1 / 0 / 0 / 0 / 1 | 0 | 4 | 2.76 | 1.60 / 2.13 / 0.77 / 0.14 | 27x / 55x / 68x / 641x | 16 of 16 |
| synthetic | er-n200-g1 | 197 | 406 | 1 | 6 | 5 / 1 / 0 / 0 / 0 / 0 | 2 | 3 | 2.78 | 1.10 / 1.40 / 0.88 / 0.16 | 26x / 45x / 91x / 273x | 16 of 16 |
| synthetic | er-n200-g2 | 198 | 425 | 1 | 6 | 5 / 1 / 0 / 0 / 0 / 0 | 1 | 3 | 1.73 | 1.36 / 1.17 / 0.52 / 0.15 | 22x / 32x / 66x / 346x | 16 of 16 |
| synthetic | ba-n200-g1 | 200 | 397 | 1 | 6 | 6 / 0 / 0 / 0 / 0 / 0 | 0 | 1 | 2.43 | 1.33 / 1.79 / 0.70 / 0.20 | 18x / 86x / 74x / 161x | 16 of 16 |
| synthetic | ba-n200-g2 | 200 | 397 | 1 | 6 | 3 / 0 / 0 / 1 / 0 / 2 | 1 | 3 | 2.30 | 1.30 / 1.23 / 0.76 / 0.15 | 110x / 57x / 68x / 243x | 16 of 16 |
| synthetic | hk-n200-g1 | 200 | 397 | 1 | 6 | 3 / 0 / 0 / 0 / 0 / 3 | 0 | 1 | 2.32 | 0.80 / 2.30 / 0.62 / 0.19 | 40x / 49x / 114x / 170x | 16 of 16 |
| synthetic | hk-n200-g2 | 200 | 397 | 1 | 6 | 2 / 1 / 0 / 0 / 0 / 3 | 1 | 2 | 3.74 | 0.93 / 1.26 / 0.80 / 0.15 | 349x / 87x / 67x / 251x | 16 of 16 |

Over all 24 networks and 144 goals: 3 goals are first reached only with local re-route or a lie (C2 to C4); C4 adds something for 55 goals (55 of them through a prefix lie).
Exactness: 384 of 384 checked what-ifs equal a full recomputation. Full recomputation was faster in 0 of them.
