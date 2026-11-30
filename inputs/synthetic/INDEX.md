# Synthetic-topology networks

Built by `ospfag-ingest synthetic`: router graphs of four kinds (Barabasi-Albert m = 2; Holme-Kim m = 2 with triad formation p = 0.5; a square grid mesh; Erdos-Renyi with mean degree 4, largest component), link costs a whole number drawn uniformly from 1..20 per link, the same in both directions, and the enterprise parts of the real-topology networks (`inputs/real/INDEX.md`), filters `planted`, seed 1.

| File | Kind | Routers | Links | Hosts | CVEs | Controllable routers |
|---|---|---|---|---|---|---|
| `syn-ba-n50-g1.json` | ba | 50 | 97 | 25 | 12 | 14 |
| `syn-ba-n50-g2.json` | ba | 50 | 97 | 25 | 7 | 20 |
| `syn-ba-n100-g1.json` | ba | 100 | 197 | 40 | 22 | 30 |
| `syn-ba-n100-g2.json` | ba | 100 | 197 | 40 | 17 | 36 |
| `syn-ba-n200-g1.json` | ba | 200 | 397 | 58 | 29 | 57 |
| `syn-ba-n200-g2.json` | ba | 200 | 397 | 58 | 24 | 62 |
| `syn-hk-n50-g1.json` | hk | 50 | 97 | 25 | 12 | 14 |
| `syn-hk-n50-g2.json` | hk | 50 | 97 | 25 | 17 | 17 |
| `syn-hk-n100-g1.json` | hk | 100 | 197 | 40 | 13 | 35 |
| `syn-hk-n100-g2.json` | hk | 100 | 197 | 40 | 14 | 37 |
| `syn-hk-n200-g1.json` | hk | 200 | 397 | 58 | 30 | 58 |
| `syn-hk-n200-g2.json` | hk | 200 | 397 | 58 | 28 | 64 |
| `syn-grid-n50-g1.json` | grid | 49 | 84 | 25 | 12 | 12 |
| `syn-grid-n50-g2.json` | grid | 49 | 84 | 25 | 17 | 14 |
| `syn-grid-n100-g1.json` | grid | 100 | 180 | 40 | 22 | 34 |
| `syn-grid-n100-g2.json` | grid | 100 | 180 | 40 | 18 | 37 |
| `syn-grid-n200-g1.json` | grid | 196 | 364 | 58 | 25 | 66 |
| `syn-grid-n200-g2.json` | grid | 196 | 364 | 58 | 25 | 56 |
| `syn-er-n50-g1.json` | er | 49 | 100 | 25 | 9 | 14 |
| `syn-er-n50-g2.json` | er | 50 | 114 | 25 | 8 | 19 |
| `syn-er-n100-g1.json` | er | 97 | 182 | 40 | 17 | 32 |
| `syn-er-n100-g2.json` | er | 95 | 185 | 40 | 21 | 30 |
| `syn-er-n200-g1.json` | er | 197 | 406 | 58 | 29 | 61 |
| `syn-er-n200-g2.json` | er | 198 | 425 | 58 | 28 | 46 |
