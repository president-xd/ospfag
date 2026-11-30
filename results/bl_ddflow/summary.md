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
| random | 11 | 4 | 5 | 200 | 28 / 46 | 434 | 0 / 13 | 0 / 12 | 0.0363 (0.3250) | 0.0000 (0.0011) | 23900x | 0.0001 (0.0025) | 0.0314 (0.0875) | 0.0208 |
| random | 17 | 8 | 5 | 200 | 29 / 48 | 806 | 0 / 41 | 0 / 43 | 0.0363 (0.3955) | 0.0000 (0.0011) | 27200x | 0.0001 (0.0028) | 0.0515 (0.1651) | 0.0337 |
| random | 27 | 16 | 5 | 200 | 18 / 28 | 1977 | 0 / 16 | 0 / 71 | 0.0352 (0.3143) | 0.0000 (0.0010) | 29300x | 0.0001 (0.0021) | 0.0780 (0.1938) | 0.0716 |
| random | 47 | 32 | 5 | 200 | 14 / 19 | 5182 | 0 / 8 | 0 / 11 | 0.0388 (0.0623) | 0.0000 (0.0001) | 32100x | 0.0001 (0.0007) | 0.1172 (0.4192) | 0.1954 |
| random | 87 | 64 | 5 | 200 | 6 / 12 | 18317 | 0 / 3 | 0 / 6 | 0.0734 (0.0935) | 0.0001 (0.0007) | 737x | 0.0002 (0.0018) | 0.3092 (1.4251) | 0.7449 |
| random | 167 | 128 | 5 | 200 | 0 / 0 | 65587 | 0 / 0 | 0 / 0 | 0.1070 (0.1132) | 0.0001 (0.0003) | 969x | 0.0003 (0.0004) | 0.9392 (3.3590) | 3.0711 |
| targeted | 11 | 4 | 5 | 200 | 138 / 178 | 434 | 7 / 50 | 8 / 66 | 0.6163 (1.0270) | 0.0023 (0.0090) | 270x | 0.0039 (0.0185) | 0.0727 (0.1261) | 0.0252 |
| targeted | 17 | 8 | 5 | 200 | 130 / 177 | 806 | 5 / 78 | 6 / 100 | 0.5155 (1.5469) | 0.0017 (0.0326) | 264x | 0.0034 (0.0658) | 0.1402 (0.2311) | 0.0394 |
| targeted | 27 | 16 | 5 | 200 | 113 / 167 | 1977 | 3 / 123 | 6 / 179 | 0.4789 (2.7135) | 0.0020 (0.0887) | 272x | 0.0034 (0.1753) | 0.2200 (0.4701) | 0.0804 |
| targeted | 47 | 32 | 5 | 200 | 108 / 161 | 5182 | 2 / 170 | 3 / 287 | 0.4095 (1.7401) | 0.0022 (0.0561) | 194x | 0.0037 (0.1154) | 0.3386 (0.8193) | 0.2087 |
| targeted | 87 | 64 | 5 | 200 | 105 / 161 | 18317 | 2 / 357 | 3 / 364 | 0.5345 (1.9700) | 0.0052 (0.0628) | 104x | 0.0078 (0.1431) | 0.8598 (2.8801) | 0.7911 |
| targeted | 167 | 128 | 5 | 200 | 58 / 92 | 65587 | 0 / 671 | 0 / 679 | 0.1291 (1.5215) | 0.0039 (0.1363) | 71x | 0.0072 (0.3684) | 2.4693 (14.20) | 3.1753 |

## From scratch (generated networks, level C2; medians over all runs of a size)

| routers | facts | rules | engine build (routing + reach + rules + both solvers) | ours: incremental solver, all rules | ours: Knuth batch | DD: load all rules to fixpoint | DD / Knuth |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 11 | 301 | 434 | 1.2748 | 0.0661 | 0.0202 | 1.4497 | 72x |
| 17 | 539 | 806 | 2.6298 | 0.1231 | 0.0363 | 1.7484 | 48x |
| 27 | 1233 | 1977 | 6.8503 | 0.3204 | 0.0773 | 2.9299 | 38x |
| 47 | 2963 | 5182 | 19.59 | 1.0278 | 0.2144 | 5.6883 | 27x |
| 87 | 10536 | 18317 | 84.91 | 4.7133 | 0.7751 | 16.53 | 21x |
| 167 | 36369 | 65587 | 380.34 | 26.71 | 3.1056 | 62.73 | 20x |

## Events that change at least one rule (generated networks, C2, both walks pooled)

Events with no rule change cost DD an empty epoch and our solver an empty commit; a deployment would skip both, so this table is the like-for-like one. *network + DD* is `engine_network_s + dd_s`: the engine with DD in place of our solvers (sum values only; the max values would come on top).

| routers | events | with removals | +/- rules (median / max) | values changed (median / max) | DD update | ours (our solver, same rule) | DD / ours | engine solvers | engine total | network + DD |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 11 | 224 | 166 | 6 / 50 | 7 / 66 | 0.6011 (0.9983) | 0.0021 (0.0088) | 269x | 0.0039 | 0.0753 | 0.6659 |
| 17 | 225 | 159 | 5 / 78 | 6 / 100 | 0.5134 (1.5289) | 0.0017 (0.0323) | 260x | 0.0035 | 0.1421 | 0.6620 |
| 27 | 195 | 131 | 3 / 123 | 6 / 179 | 0.5196 (2.7187) | 0.0021 (0.0903) | 255x | 0.0037 | 0.2312 | 0.7091 |
| 47 | 180 | 122 | 2 / 170 | 5 / 287 | 0.5599 (1.8921) | 0.0035 (0.0732) | 143x | 0.0058 | 0.3938 | 1.1723 |
| 87 | 173 | 111 | 2 / 357 | 4 / 364 | 0.5605 (2.1174) | 0.0056 (0.0696) | 96x | 0.0086 | 1.0101 | 2.0302 |
| 167 | 92 | 58 | 2 / 671 | 3 / 679 | 0.6277 (1.7492) | 0.0091 (0.2339) | 58x | 0.0144 | 9.9469 | 10.98 |

## Update time by number of values changed (all generated events that change a rule)

| values changed | events | +/- rules (median) | DD update (median) | ours (median) | DD / ours (median) | Knuth from scratch (median) |
|---|---:|---:|---:|---:|---:|---:|
| 1-3 | 332 | 1 | 0.3836 | 0.0016 | 224x | 0.2042 |
| 4-30 | 604 | 4 | 0.5988 | 0.0029 | 202x | 0.0781 |
| 31-300 | 147 | 31 | 1.5440 | 0.0346 | 41x | 0.0417 |
| > 300 | 6 | 670 | 8.4348 | 0.8862 | 10x | 3.1513 |

## Rule removals vs insertions (all generated events that change a rule)

| events | n | values changed (median) | DD update (median) | ours (median) | DD / ours (median) |
|---|---:|---:|---:|---:|---:|
| with removals | 747 | 6 | 0.5988 | 0.0035 | 172x |
| removals only | 336 | 4 | 0.4782 | 0.0026 | 177x |
| insertions only | 342 | 4 | 0.4618 | 0.0025 | 184x |

## By event kind (167 routers, events that change a rule, both walks)

| kind | events | rules removed (median) | rules added (median) | values changed (median) | DD update | ours (our solver, same rule) | engine total |
|---|---:|---:|---:|---:|---:|---:|---:|
| fail | 30 | 1 | 1 | 4 | 0.6614 | 0.0100 | 6.7797 |
| restore | 24 | 1 | 1 | 4 | 0.7084 | 0.0091 | 6.9258 |
| cost | 28 | 1 | 1 | 3 | 0.5342 | 0.0085 | 10.32 |
| cost_restore | 10 | 1 | 1 | 4 | 0.6139 | 0.0104 | 11.36 |
