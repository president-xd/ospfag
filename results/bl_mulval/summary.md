MulVAL (XSB 3.8.0, risksense/mulval commit 07d279f, in Docker; see `baselines/mulval/README.md`) gets the same two-direction reach as our model as `hacl` facts, so this checks the attack-graph part: exploit chaining from the start host. It is compared with our level C0 (no router can be taken over, routing fixed). Written by `bl-mulval summary` from `compare.csv` and `timing.csv`.

| Set | Networks | Goals | Goals reached, ours / MulVAL | Goal sets identical | Compromisable-host sets identical |
|---|---|---|---|---|---|
| generated (ospfag generate) | 7 | 42 | 29 / 29 | 7 of 7 | 7 of 7 |
| golden company | 11 | 66 | 12 / 12 | 11 of 11 | 11 of 11 |
| golden random | 40 | 156 | 83 / 83 | 40 of 40 | 40 of 40 |
| inputs/ | 2 | 12 | 10 / 10 | 2 of 2 | 2 of 2 |
| worked examples | 2 | 2 | 0 / 0 | 2 of 2 | 2 of 2 |
| **all** | 62 | 278 | 134 / 134 | 62 of 62 | 62 of 62 |

Differences: none.

Timing: MulVAL's full run inside the container (`graph_gen.sh -l`: XSB reasoning, attack-graph construction and output), against our C0 build (routing, reach, rules and solve). Minimum of the repeats. Our reach computation that produced MulVAL's `hacl` facts is not in MulVAL's time (`export_s`).

| Network | Routers | Hosts | hacl facts | MulVAL (s) | Ours, C0 build (s) | MulVAL / ours |
|---|---|---|---|---|---|---|
| gen_s1_a004 | 11 | 22 | 555 | 0.276 | 0.00060 | 460x |
| gen_s1_a008 | 17 | 34 | 1263 | 0.353 | 0.00148 | 239x |
| gen_s1_a016 | 27 | 58 | 3543 | -1.457 | 0.00237 | -615x |
| gen_s1_a032 | 47 | 106 | 11559 | 1.557 | 0.00542 | 287x |
| gen_s1_a064 | 87 | 202 | 41415 | 3.114 | 0.02623 | 119x |
| gen_s1_a128 | 167 | 394 | 156423 | 16.477 | 0.09703 | 170x |
| gen_s1_a256 | 327 | 778 | 607623 | 67.198 | 0.55507 | 121x |

On the 55 smaller networks (worked examples, golden and inputs/), MulVAL takes a median 0.18 s, mostly the fixed cost of starting XSB and Java. Every repeat is in `bench_log.txt`; the conditions of the final run (power, other jobs) are in `results/final_logs/steps.txt`.
