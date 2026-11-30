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
| random | 11 | 4 | 5 | 200 | 28 / 46 | 434 | 0 / 13 | 0 / 12 | 0.0365 (0.3289) | 0.0000 (0.0010) | 26200x | 0.0001 (0.0025) | 0.0345 (0.0955) | 0.0192 |
| random | 17 | 8 | 5 | 200 | 29 / 48 | 806 | 0 / 41 | 0 / 43 | 0.0362 (0.4096) | 0.0000 (0.0014) | 27400x | 0.0001 (0.0030) | 0.0564 (0.1841) | 0.0321 |
| random | 27 | 16 | 5 | 200 | 18 / 28 | 1977 | 0 / 16 | 0 / 71 | 0.0360 (0.3153) | 0.0000 (0.0010) | 30800x | 0.0001 (0.0023) | 0.0917 (0.2244) | 0.0720 |
| random | 47 | 32 | 5 | 200 | 14 / 19 | 5182 | 0 / 8 | 0 / 11 | 0.0394 (0.0623) | 0.0000 (0.0002) | 34800x | 0.0001 (0.0007) | 0.1330 (0.4860) | 0.1927 |
| random | 87 | 64 | 5 | 200 | 6 / 12 | 18317 | 0 / 3 | 0 / 6 | 0.0752 (0.0951) | 0.0001 (0.0006) | 864x | 0.0002 (0.0018) | 0.3439 (1.5983) | 0.7452 |
| random | 167 | 128 | 5 | 200 | 0 / 0 | 65587 | 0 / 0 | 0 / 0 | 0.1110 (0.1228) | 0.0002 (0.0004) | 592x | 0.0004 (0.0006) | 1.0314 (4.0649) | 3.1083 |
| targeted | 11 | 4 | 5 | 200 | 138 / 178 | 434 | 7 / 50 | 8 / 66 | 0.6080 (1.0376) | 0.0022 (0.0083) | 278x | 0.0041 (0.0183) | 0.0804 (0.1385) | 0.0215 |
| targeted | 17 | 8 | 5 | 200 | 130 / 177 | 806 | 5 / 78 | 6 / 100 | 0.5474 (1.6186) | 0.0023 (0.0307) | 231x | 0.0039 (0.0628) | 0.1622 (0.2646) | 0.0414 |
| targeted | 27 | 16 | 5 | 200 | 113 / 167 | 1977 | 3 / 123 | 6 / 179 | 0.4859 (2.7031) | 0.0019 (0.0799) | 267x | 0.0036 (0.1640) | 0.2491 (0.4888) | 0.0838 |
| targeted | 47 | 32 | 5 | 200 | 108 / 161 | 5182 | 2 / 170 | 3 / 287 | 0.4419 (1.7583) | 0.0024 (0.0518) | 178x | 0.0040 (0.1034) | 0.3927 (0.8553) | 0.2078 |
| targeted | 87 | 64 | 5 | 200 | 105 / 161 | 18317 | 2 / 357 | 3 / 364 | 0.5180 (2.0093) | 0.0052 (0.0575) | 105x | 0.0078 (0.1323) | 0.9694 (3.2808) | 0.7944 |
| targeted | 167 | 128 | 5 | 200 | 58 / 92 | 65587 | 0 / 671 | 0 / 679 | 0.1288 (1.5894) | 0.0035 (0.1269) | 72x | 0.0074 (0.3638) | 2.7304 (16.75) | 3.2085 |

## From scratch (generated networks, level C2; medians over all runs of a size)

| routers | facts | rules | engine build (routing + reach + rules + both solvers) | ours: incremental solver, all rules | ours: Knuth batch | DD: load all rules to fixpoint | DD / Knuth |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 11 | 301 | 434 | 3.0437 | 0.0662 | 0.0206 | 1.5862 | 77x |
| 17 | 539 | 806 | 2.6921 | 0.1160 | 0.0358 | 1.7830 | 50x |
| 27 | 1233 | 1977 | 7.0008 | 0.3163 | 0.0790 | 3.0256 | 38x |
| 47 | 2963 | 5182 | 20.12 | 0.9535 | 0.2181 | 5.6679 | 26x |
| 87 | 10536 | 18317 | 85.87 | 4.4678 | 0.7795 | 16.67 | 21x |
| 167 | 36369 | 65587 | 392.79 | 24.87 | 3.1607 | 68.17 | 22x |

## Events that change at least one rule (generated networks, C2, both walks pooled)

Events with no rule change cost DD an empty epoch and our solver an empty commit; a deployment would skip both, so this table is the like-for-like one. *network + DD* is `engine_network_s + dd_s`: the engine with DD in place of our solvers (sum values only; the max values would come on top).

| routers | events | with removals | +/- rules (median / max) | values changed (median / max) | DD update | ours (our solver, same rule) | DD / ours | engine solvers | engine total | network + DD |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 11 | 224 | 166 | 6 / 50 | 7 / 66 | 0.6065 (1.0185) | 0.0021 (0.0083) | 278x | 0.0040 | 0.0815 | 0.6849 |
| 17 | 225 | 159 | 5 / 78 | 6 / 100 | 0.5449 (1.6033) | 0.0023 (0.0302) | 228x | 0.0038 | 0.1622 | 0.6977 |
| 27 | 195 | 131 | 3 / 123 | 6 / 179 | 0.5351 (2.7075) | 0.0020 (0.0816) | 243x | 0.0040 | 0.2635 | 0.7595 |
| 47 | 180 | 122 | 2 / 170 | 5 / 287 | 0.5407 (1.8282) | 0.0037 (0.0656) | 138x | 0.0061 | 0.4444 | 1.2440 |
| 87 | 173 | 111 | 2 / 357 | 4 / 364 | 0.5634 (2.0963) | 0.0056 (0.0609) | 93x | 0.0085 | 1.1786 | 2.2115 |
| 167 | 92 | 58 | 2 / 671 | 3 / 679 | 0.5849 (1.7622) | 0.0092 (0.2155) | 59x | 0.0146 | 11.53 | 12.20 |

## Update time by number of values changed (all generated events that change a rule)

| values changed | events | +/- rules (median) | DD update (median) | ours (median) | DD / ours (median) | Knuth from scratch (median) |
|---|---:|---:|---:|---:|---:|---:|
| 1-3 | 332 | 1 | 0.3926 | 0.0017 | 227x | 0.2047 |
| 4-30 | 604 | 4 | 0.6080 | 0.0030 | 195x | 0.0735 |
| 31-300 | 147 | 31 | 1.6033 | 0.0330 | 44x | 0.0469 |
| > 300 | 6 | 670 | 8.4923 | 0.8124 | 11x | 3.1703 |

## Rule removals vs insertions (all generated events that change a rule)

| events | n | values changed (median) | DD update (median) | ours (median) | DD / ours (median) |
|---|---:|---:|---:|---:|---:|
| with removals | 747 | 6 | 0.6072 | 0.0037 | 159x |
| removals only | 336 | 4 | 0.4860 | 0.0029 | 168x |
| insertions only | 342 | 4 | 0.4806 | 0.0027 | 180x |

## By event kind (167 routers, events that change a rule, both walks)

| kind | events | rules removed (median) | rules added (median) | values changed (median) | DD update | ours (our solver, same rule) | engine total |
|---|---:|---:|---:|---:|---:|---:|---:|
| fail | 30 | 1 | 1 | 4 | 0.6480 | 0.0096 | 7.8625 |
| restore | 24 | 1 | 1 | 4 | 0.7392 | 0.0107 | 7.8846 |
| cost | 28 | 1 | 1 | 3 | 0.5344 | 0.0086 | 11.95 |
| cost_restore | 10 | 1 | 1 | 4 | 0.6022 | 0.0102 | 12.96 |
