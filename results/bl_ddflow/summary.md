# BL7: Differential Dataflow vs. our incremental solver

differential-dataflow 0.26.1, timely 0.32.0, one worker thread. Times in milliseconds. Written by `bl-ddflow bench`; per-event rows in `events.csv`, per-run rows in `runs.csv`. Generated networks: each run repeated 3 time(s) with the same events; every time is the minimum over the repeats.

## Correctness

| set | walk | runs | events | events with removals | fact values compared | runs exact (DD) | events exact (DD) | differing facts | stand-alone solver and Knuth agree |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| golden | random | 354 | 4248 | 692 | 379717 | 354 | 4248 | 0 | yes |
| golden | targeted | 354 | 4248 | 1369 | 379717 | 354 | 4248 | 0 | yes |
| gen | random | 30 | 1200 | 95 | 10236716 | 30 | 1200 | 0 | yes |
| gen | targeted | 30 | 1200 | 652 | 10236716 | 30 | 1200 | 0 | yes |

Every comparison is over every fact id (a fact without a value must be absent from the DD output).

## Update time per event (generated networks, level C2)

Medians over all events of all seeds of a size (p90 in brackets). *random*: a random walk of link changes; *targeted*: every failure and cost change is the one of 40 random candidates that changes the most values (restorations follow). *DD* and *ours* get the same input: the rule-set difference. *engine solvers* is `Stats.seconds - Stats.seconds_network` (our sum and max solvers inside `apply_permanent`); *engine total* is `Stats.seconds` (routing, reach re-checks, rule refresh, both solvers). *Knuth* is a from-scratch recomputation of the new rule set.

| walk | routers | access | nets | events | events with removals / any rule change | rules | +/- rules per event (median / max) | values changed (median / max) | DD update | ours (sum solver) | DD / ours | engine solvers | engine total | Knuth from scratch |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| random | 11 | 4 | 5 | 200 | 28 / 46 | 434 | 0 / 13 | 0 / 12 | 0.0537 (0.5322) | 0.0001 (0.0018) | 665x | 0.0002 (0.0038) | 0.0525 (0.1359) | 0.0290 |
| random | 17 | 8 | 5 | 200 | 29 / 48 | 806 | 0 / 41 | 0 / 43 | 0.0558 (0.5856) | 0.0001 (0.0022) | 571x | 0.0002 (0.0046) | 0.0833 (0.2689) | 0.0479 |
| random | 27 | 16 | 5 | 200 | 18 / 28 | 1977 | 0 / 16 | 0 / 71 | 0.0573 (0.4718) | 0.0001 (0.0016) | 594x | 0.0002 (0.0036) | 0.1422 (0.3499) | 0.1065 |
| random | 47 | 32 | 5 | 200 | 14 / 19 | 5182 | 0 / 8 | 0 / 11 | 0.0652 (0.1565) | 0.0001 (0.0003) | 615x | 0.0002 (0.0010) | 0.2768 (0.8252) | 0.2883 |
| random | 87 | 64 | 5 | 200 | 6 / 12 | 18317 | 0 / 3 | 0 / 6 | 0.1108 (0.1351) | 0.0002 (0.0010) | 574x | 0.0003 (0.0021) | 0.8556 (2.5087) | 1.0748 |
| random | 167 | 128 | 5 | 200 | 0 / 0 | 65587 | 0 / 0 | 0 / 0 | 0.1409 (0.1490) | 0.0004 (0.0006) | 334x | 0.0005 (0.0007) | 2.9210 (6.0749) | 4.3677 |
| targeted | 11 | 4 | 5 | 200 | 138 / 178 | 434 | 7 / 50 | 8 / 66 | 0.9735 (1.5794) | 0.0039 (0.0142) | 246x | 0.0067 (0.0310) | 0.1198 (0.2020) | 0.0332 |
| targeted | 17 | 8 | 5 | 200 | 130 / 177 | 806 | 5 / 78 | 6 / 100 | 0.8466 (2.3459) | 0.0037 (0.0480) | 212x | 0.0066 (0.0886) | 0.2421 (0.3873) | 0.0555 |
| targeted | 27 | 16 | 5 | 200 | 113 / 167 | 1977 | 3 / 123 | 6 / 179 | 0.8027 (4.2340) | 0.0042 (0.1096) | 206x | 0.0076 (0.2293) | 0.4023 (0.7727) | 0.1309 |
| targeted | 47 | 32 | 5 | 200 | 108 / 161 | 5182 | 2 / 170 | 3 / 287 | 0.6402 (2.6358) | 0.0035 (0.0651) | 179x | 0.0062 (0.1359) | 0.6520 (1.2663) | 0.3159 |
| targeted | 87 | 64 | 5 | 200 | 105 / 161 | 18317 | 2 / 357 | 3 / 364 | 0.7094 (2.7949) | 0.0062 (0.0731) | 115x | 0.0097 (0.1634) | 1.5472 (4.8069) | 1.1199 |
| targeted | 167 | 128 | 5 | 200 | 58 / 92 | 65587 | 0 / 671 | 0 / 679 | 0.1619 (2.1614) | 0.0045 (0.1545) | 78x | 0.0088 (0.4239) | 5.1206 (24.41) | 4.4946 |

## From scratch (generated networks, level C2; medians over all runs of a size)

| routers | facts | rules | engine build (routing + reach + rules + both solvers) | ours: incremental solver, all rules | ours: Knuth batch | DD: load all rules to fixpoint | DD / Knuth |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 11 | 301 | 434 | 1.8790 | 0.0981 | 0.0283 | 2.2854 | 81x |
| 17 | 539 | 806 | 4.2399 | 0.1875 | 0.0523 | 2.7057 | 52x |
| 27 | 1233 | 1977 | 9.9945 | 0.4500 | 0.1162 | 4.3020 | 37x |
| 47 | 2963 | 5182 | 29.03 | 1.5040 | 0.3385 | 8.4871 | 25x |
| 87 | 10536 | 18317 | 120.85 | 6.0301 | 1.0994 | 23.06 | 21x |
| 167 | 36369 | 65587 | 569.16 | 34.49 | 4.5449 | 91.90 | 20x |

## Events that change at least one rule (generated networks, C2, both walks pooled)

Events with no rule change cost DD an empty epoch and our solver an empty commit; a deployment would skip both, so this table is the like-for-like one. *network + DD* is `engine_network_s + dd_s`: the engine with DD in place of our solvers (sum values only; the max values would come on top).

| routers | events | with removals | +/- rules (median / max) | values changed (median / max) | DD update | ours (sum solver) | DD / ours | engine solvers | engine total | network + DD |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 11 | 224 | 166 | 6 / 50 | 7 / 66 | 0.9300 (1.5351) | 0.0038 (0.0135) | 246x | 0.0065 | 0.1224 | 1.0468 |
| 17 | 225 | 159 | 5 / 78 | 6 / 100 | 0.8225 (2.3144) | 0.0034 (0.0476) | 208x | 0.0065 | 0.2421 | 1.0618 |
| 27 | 195 | 131 | 3 / 123 | 6 / 179 | 0.8575 (4.2550) | 0.0045 (0.1233) | 195x | 0.0080 | 0.4183 | 1.2381 |
| 47 | 180 | 122 | 2 / 170 | 5 / 287 | 0.7981 (2.7721) | 0.0055 (0.0874) | 143x | 0.0091 | 0.7062 | 1.8988 |
| 87 | 173 | 111 | 2 / 357 | 4 / 364 | 0.7710 (2.9253) | 0.0068 (0.0765) | 102x | 0.0108 | 1.7434 | 3.2199 |
| 167 | 92 | 58 | 2 / 671 | 3 / 679 | 0.8494 (2.4325) | 0.0111 (0.2572) | 64x | 0.0180 | 15.43 | 18.02 |

## Update time by number of values changed (all generated events that change a rule)

| values changed | events | +/- rules (median) | DD update (median) | ours (median) | DD / ours (median) | Knuth from scratch (median) |
|---|---:|---:|---:|---:|---:|---:|
| 1-3 | 332 | 1 | 0.5680 | 0.0028 | 199x | 0.3052 |
| 4-30 | 604 | 4 | 0.9247 | 0.0053 | 173x | 0.1231 |
| 31-300 | 147 | 31 | 2.3312 | 0.0532 | 45x | 0.0719 |
| > 300 | 6 | 670 | 11.75 | 1.0125 | 14x | 4.4560 |

## Rule removals vs insertions (all generated events that change a rule)

| events | n | values changed (median) | DD update (median) | ours (median) | DD / ours (median) |
|---|---:|---:|---:|---:|---:|
| with removals | 747 | 6 | 0.9072 | 0.0059 | 149x |
| removals only | 336 | 4 | 0.7007 | 0.0048 | 147x |
| insertions only | 342 | 4 | 0.6867 | 0.0042 | 172x |

## By event kind (167 routers, events that change a rule, both walks)

| kind | events | rules removed (median) | rules added (median) | values changed (median) | DD update | ours (sum solver) | engine total |
|---|---:|---:|---:|---:|---:|---:|---:|
| fail | 30 | 1 | 1 | 4 | 0.9918 | 0.0111 | 12.10 |
| restore | 24 | 1 | 1 | 4 | 1.0069 | 0.0136 | 12.60 |
| cost | 28 | 1 | 1 | 3 | 0.7822 | 0.0110 | 19.77 |
| cost_restore | 10 | 1 | 1 | 4 | 0.8414 | 0.0116 | 18.20 |
