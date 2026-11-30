# BL7: Differential Dataflow vs. our incremental solver (sum rule)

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

| walk | routers | access | nets | events | events with removals / any rule change | rules | +/- rules per event (median / max) | values changed (median / max) | DD update | ours (our solver, same rule) | DD / ours | engine solvers | engine total | Knuth from scratch |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| random | 11 | 4 | 5 | 200 | 28 / 46 | 434 | 0 / 13 | 0 / 12 | 0.0367 (0.3300) | 0.0000 (0.0011) | 25600x | 0.0001 (0.0025) | 0.0349 (0.0957) | 0.0196 |
| random | 17 | 8 | 5 | 200 | 29 / 48 | 806 | 0 / 41 | 0 / 43 | 0.0365 (0.3996) | 0.0000 (0.0016) | 27800x | 0.0001 (0.0032) | 0.0567 (0.1833) | 0.0327 |
| random | 27 | 16 | 5 | 200 | 18 / 28 | 1977 | 0 / 16 | 0 / 71 | 0.0361 (0.3122) | 0.0000 (0.0011) | 31200x | 0.0001 (0.0025) | 0.0886 (0.2244) | 0.0722 |
| random | 47 | 32 | 5 | 200 | 14 / 19 | 5182 | 0 / 8 | 0 / 11 | 0.0420 (0.0635) | 0.0000 (0.0002) | 36500x | 0.0001 (0.0009) | 0.1559 (0.5266) | 0.2007 |
| random | 87 | 64 | 5 | 200 | 6 / 12 | 18317 | 0 / 3 | 0 / 6 | 0.0765 (0.1077) | 0.0001 (0.0008) | 880x | 0.0002 (0.0018) | 0.3577 (1.7815) | 0.7594 |
| random | 167 | 128 | 5 | 200 | 0 / 0 | 65587 | 0 / 0 | 0 / 0 | 0.1069 (0.1150) | 0.0001 (0.0003) | 999x | 0.0004 (0.0005) | 1.0342 (3.7229) | 3.1102 |
| targeted | 11 | 4 | 5 | 200 | 138 / 178 | 434 | 7 / 50 | 8 / 66 | 0.6106 (1.0455) | 0.0022 (0.0084) | 276x | 0.0041 (0.0179) | 0.0794 (0.1375) | 0.0223 |
| targeted | 17 | 8 | 5 | 200 | 130 / 177 | 806 | 5 / 78 | 6 / 100 | 0.5441 (1.6022) | 0.0023 (0.0312) | 221x | 0.0041 (0.0632) | 0.1592 (0.2651) | 0.0395 |
| targeted | 27 | 16 | 5 | 200 | 113 / 167 | 1977 | 3 / 123 | 6 / 179 | 0.4944 (2.7315) | 0.0024 (0.0829) | 222x | 0.0041 (0.1649) | 0.2578 (0.5136) | 0.0872 |
| targeted | 47 | 32 | 5 | 200 | 108 / 161 | 5182 | 2 / 170 | 3 / 287 | 0.4321 (1.7832) | 0.0027 (0.0549) | 155x | 0.0047 (0.1126) | 0.4193 (0.9031) | 0.2158 |
| targeted | 87 | 64 | 5 | 200 | 105 / 161 | 18317 | 2 / 357 | 3 / 364 | 0.5230 (1.9992) | 0.0052 (0.0596) | 102x | 0.0079 (0.1380) | 1.0248 (3.5615) | 0.8084 |
| targeted | 167 | 128 | 5 | 200 | 58 / 92 | 65587 | 0 / 671 | 0 / 679 | 0.1267 (1.5235) | 0.0036 (0.1326) | 73x | 0.0073 (0.3647) | 2.7763 (16.30) | 3.1905 |

## From scratch (generated networks, level C2; medians over all runs of a size)

| routers | facts | rules | engine build (routing + reach + rules + both solvers) | ours: incremental solver, all rules | ours: Knuth batch | DD: load all rules to fixpoint | DD / Knuth |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 11 | 301 | 434 | 1.3485 | 0.0662 | 0.0206 | 1.4702 | 71x |
| 17 | 539 | 806 | 2.7128 | 0.1201 | 0.0355 | 1.8033 | 51x |
| 27 | 1233 | 1977 | 7.1767 | 0.3273 | 0.0822 | 2.9802 | 36x |
| 47 | 2963 | 5182 | 20.11 | 0.9856 | 0.2200 | 5.6519 | 26x |
| 87 | 10536 | 18317 | 86.62 | 4.5262 | 0.7965 | 16.27 | 20x |
| 167 | 36369 | 65587 | 382.94 | 25.18 | 3.1323 | 63.51 | 20x |

## Events that change at least one rule (generated networks, C2, both walks pooled)

Events with no rule change cost DD an empty epoch and our solver an empty commit; a deployment would skip both, so this table is the like-for-like one. *network + DD* is `engine_network_s + dd_s`: the engine with DD in place of our solvers (sum values only; the max values would come on top).

| routers | events | with removals | +/- rules (median / max) | values changed (median / max) | DD update | ours (our solver, same rule) | DD / ours | engine solvers | engine total | network + DD |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 11 | 224 | 166 | 6 / 50 | 7 / 66 | 0.5981 (0.9766) | 0.0022 (0.0083) | 269x | 0.0040 | 0.0817 | 0.6699 |
| 17 | 225 | 159 | 5 / 78 | 6 / 100 | 0.5420 (1.5661) | 0.0021 (0.0308) | 215x | 0.0041 | 0.1608 | 0.7086 |
| 27 | 195 | 131 | 3 / 123 | 6 / 179 | 0.5338 (2.7653) | 0.0025 (0.0847) | 208x | 0.0046 | 0.2694 | 0.7833 |
| 47 | 180 | 122 | 2 / 170 | 5 / 287 | 0.5852 (1.8962) | 0.0048 (0.0657) | 123x | 0.0071 | 0.4859 | 1.3143 |
| 87 | 173 | 111 | 2 / 357 | 4 / 364 | 0.5725 (2.1168) | 0.0058 (0.0645) | 91x | 0.0092 | 1.2153 | 2.2106 |
| 167 | 92 | 58 | 2 / 671 | 3 / 679 | 0.6158 (1.7063) | 0.0091 (0.2121) | 59x | 0.0144 | 11.22 | 11.87 |

## Update time by number of values changed (all generated events that change a rule)

| values changed | events | +/- rules (median) | DD update (median) | ours (median) | DD / ours (median) | Knuth from scratch (median) |
|---|---:|---:|---:|---:|---:|---:|
| 1-3 | 332 | 1 | 0.3964 | 0.0021 | 186x | 0.2119 |
| 4-30 | 604 | 4 | 0.6106 | 0.0034 | 177x | 0.0828 |
| 31-300 | 147 | 31 | 1.5661 | 0.0356 | 42x | 0.0410 |
| > 300 | 6 | 670 | 8.4549 | 0.8217 | 11x | 3.2328 |

## Rule removals vs insertions (all generated events that change a rule)

| events | n | values changed (median) | DD update (median) | ours (median) | DD / ours (median) |
|---|---:|---:|---:|---:|---:|
| with removals | 747 | 6 | 0.6065 | 0.0038 | 154x |
| removals only | 336 | 4 | 0.4805 | 0.0033 | 149x |
| insertions only | 342 | 4 | 0.4655 | 0.0030 | 154x |

## By event kind (167 routers, events that change a rule, both walks)

| kind | events | rules removed (median) | rules added (median) | values changed (median) | DD update | ours (our solver, same rule) | engine total |
|---|---:|---:|---:|---:|---:|---:|---:|
| fail | 30 | 1 | 1 | 4 | 0.6545 | 0.0097 | 7.7347 |
| restore | 24 | 1 | 1 | 4 | 0.7328 | 0.0097 | 7.9176 |
| cost | 28 | 1 | 1 | 3 | 0.5627 | 0.0083 | 11.65 |
| cost_restore | 10 | 1 | 1 | 4 | 0.6634 | 0.0095 | 12.83 |
