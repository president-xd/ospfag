# BL7: Differential Dataflow vs. our incremental solver (max rule)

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
| random | 11 | 4 | 5 | 200 | 28 / 46 | 434 | 0 / 13 | 0 / 12 | 0.0360 (0.3301) | 0.0000 (0.0010) | 25300x | 0.0001 (0.0024) | 0.0308 (0.0885) | 0.0192 |
| random | 17 | 8 | 5 | 200 | 29 / 48 | 806 | 0 / 41 | 0 / 43 | 0.0356 (0.4056) | 0.0000 (0.0012) | 24900x | 0.0001 (0.0028) | 0.0507 (0.1671) | 0.0314 |
| random | 27 | 16 | 5 | 200 | 18 / 28 | 1977 | 0 / 16 | 0 / 71 | 0.0351 (0.3173) | 0.0000 (0.0009) | 29100x | 0.0001 (0.0023) | 0.0782 (0.1917) | 0.0712 |
| random | 47 | 32 | 5 | 200 | 14 / 19 | 5182 | 0 / 8 | 0 / 11 | 0.0380 (0.0611) | 0.0000 (0.0001) | 31500x | 0.0001 (0.0006) | 0.1155 (0.4048) | 0.1912 |
| random | 87 | 64 | 5 | 200 | 6 / 12 | 18317 | 0 / 3 | 0 / 6 | 0.0754 (0.0922) | 0.0001 (0.0007) | 686x | 0.0002 (0.0017) | 0.3163 (1.4445) | 0.7451 |
| random | 167 | 128 | 5 | 200 | 0 / 0 | 65587 | 0 / 0 | 0 / 0 | 0.1066 (0.1148) | 0.0002 (0.0003) | 552x | 0.0003 (0.0004) | 0.9307 (3.3193) | 3.0660 |
| targeted | 11 | 4 | 5 | 200 | 138 / 178 | 434 | 7 / 50 | 8 / 66 | 0.6001 (1.0307) | 0.0022 (0.0083) | 274x | 0.0041 (0.0187) | 0.0713 (0.1270) | 0.0211 |
| targeted | 17 | 8 | 5 | 200 | 130 / 177 | 806 | 5 / 78 | 6 / 100 | 0.5349 (1.5693) | 0.0018 (0.0308) | 267x | 0.0033 (0.0665) | 0.1420 (0.2301) | 0.0361 |
| targeted | 27 | 16 | 5 | 200 | 113 / 167 | 1977 | 3 / 123 | 6 / 179 | 0.4824 (2.7023) | 0.0019 (0.0836) | 288x | 0.0034 (0.1720) | 0.2184 (0.4704) | 0.0830 |
| targeted | 47 | 32 | 5 | 200 | 108 / 161 | 5182 | 2 / 170 | 3 / 287 | 0.4280 (1.7592) | 0.0022 (0.0562) | 196x | 0.0037 (0.1162) | 0.3390 (0.7960) | 0.2066 |
| targeted | 87 | 64 | 5 | 200 | 105 / 161 | 18317 | 2 / 357 | 3 / 364 | 0.5281 (2.0404) | 0.0050 (0.0617) | 104x | 0.0077 (0.1411) | 0.8545 (2.8667) | 0.7885 |
| targeted | 167 | 128 | 5 | 200 | 58 / 92 | 65587 | 0 / 671 | 0 / 679 | 0.1281 (1.5343) | 0.0037 (0.1349) | 73x | 0.0071 (0.3735) | 2.4707 (14.21) | 3.1615 |

## From scratch (generated networks, level C2; medians over all runs of a size)

| routers | facts | rules | engine build (routing + reach + rules + both solvers) | ours: incremental solver, all rules | ours: Knuth batch | DD: load all rules to fixpoint | DD / Knuth |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 11 | 301 | 434 | 1.2649 | 0.0652 | 0.0197 | 1.4247 | 72x |
| 17 | 539 | 806 | 2.6348 | 0.1250 | 0.0350 | 1.7099 | 49x |
| 27 | 1233 | 1977 | 6.8734 | 0.3267 | 0.0787 | 3.0504 | 39x |
| 47 | 2963 | 5182 | 19.54 | 0.9929 | 0.2136 | 5.6408 | 26x |
| 87 | 10536 | 18317 | 85.14 | 4.6904 | 0.7855 | 16.32 | 21x |
| 167 | 36369 | 65587 | 385.86 | 26.26 | 3.0995 | 62.81 | 20x |

## Events that change at least one rule (generated networks, C2, both walks pooled)

Events with no rule change cost DD an empty epoch and our solver an empty commit; a deployment would skip both, so this table is the like-for-like one. *network + DD* is `engine_network_s + dd_s`: the engine with DD in place of our solvers (sum values only; the max values would come on top).

| routers | events | with removals | +/- rules (median / max) | values changed (median / max) | DD update | ours (our solver, same rule) | DD / ours | engine solvers | engine total | network + DD |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 11 | 224 | 166 | 6 / 50 | 7 / 66 | 0.5989 (1.0001) | 0.0020 (0.0082) | 281x | 0.0038 | 0.0740 | 0.6638 |
| 17 | 225 | 159 | 5 / 78 | 6 / 100 | 0.5308 (1.5386) | 0.0018 (0.0304) | 254x | 0.0033 | 0.1428 | 0.6651 |
| 27 | 195 | 131 | 3 / 123 | 6 / 179 | 0.5206 (2.7183) | 0.0020 (0.0847) | 259x | 0.0038 | 0.2291 | 0.7054 |
| 47 | 180 | 122 | 2 / 170 | 5 / 287 | 0.5227 (1.8766) | 0.0034 (0.0722) | 141x | 0.0057 | 0.3854 | 1.1568 |
| 87 | 173 | 111 | 2 / 357 | 4 / 364 | 0.5666 (2.1058) | 0.0056 (0.0655) | 97x | 0.0086 | 1.0254 | 2.0428 |
| 167 | 92 | 58 | 2 / 671 | 3 / 679 | 0.5871 (1.7345) | 0.0091 (0.2214) | 59x | 0.0147 | 10.04 | 10.98 |

## Update time by number of values changed (all generated events that change a rule)

| values changed | events | +/- rules (median) | DD update (median) | ours (median) | DD / ours (median) | Knuth from scratch (median) |
|---|---:|---:|---:|---:|---:|---:|
| 1-3 | 332 | 1 | 0.3924 | 0.0016 | 227x | 0.2036 |
| 4-30 | 604 | 4 | 0.5991 | 0.0028 | 202x | 0.0807 |
| 31-300 | 147 | 31 | 1.5386 | 0.0329 | 43x | 0.0409 |
| > 300 | 6 | 670 | 8.3934 | 0.8641 | 10x | 3.1876 |

## Rule removals vs insertions (all generated events that change a rule)

| events | n | values changed (median) | DD update (median) | ours (median) | DD / ours (median) |
|---|---:|---:|---:|---:|---:|
| with removals | 747 | 6 | 0.5974 | 0.0035 | 166x |
| removals only | 336 | 4 | 0.4878 | 0.0027 | 178x |
| insertions only | 342 | 4 | 0.4738 | 0.0025 | 180x |

## By event kind (167 routers, events that change a rule, both walks)

| kind | events | rules removed (median) | rules added (median) | values changed (median) | DD update | ours (our solver, same rule) | engine total |
|---|---:|---:|---:|---:|---:|---:|---:|
| fail | 30 | 1 | 1 | 4 | 0.6578 | 0.0097 | 6.8004 |
| restore | 24 | 1 | 1 | 4 | 0.7291 | 0.0097 | 6.8487 |
| cost | 28 | 1 | 1 | 3 | 0.5344 | 0.0087 | 10.42 |
| cost_restore | 10 | 1 | 1 | 4 | 0.6079 | 0.0101 | 11.53 |
