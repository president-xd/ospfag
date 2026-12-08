# Two own-link lies on the ladder networks

Source: goals.csv (complete run). Networks: 360. Goals: 2160.

## Checks against results/ladder

All checks passed: same goals and router counts; 0-lie LB equals C2 LB; reachable with one lie exactly when C3 is; lb_1_lie <= C3_lb everywhere (506 goals strictly lower, because the ladder keeps the lowest-(UB, LB) scenario and this search the lowest LB); LB never rises with more lies.

## What the second lie adds

- Goals made reachable by a second lie (lb_2_lies set, lb_1_lie empty): 5
  - by ladder first_level: {'C4': 5}
- Goals whose LB a second lie lowers: 476
  - drop in cost units: median 0.231382, max 3.348134
  - drop relative to the one-lie LB: median 12.2 %, max 74.5 %
  - by ladder first_level: {'C0': 85, 'C1': 389, 'C3': 2}
- Ladder first_level of all goals searched: {'C0': 821, 'C1': 1005, 'C3': 21, 'C4': 36, 'none': 277}

| Access routers | Filters | Vuln frac | Networks | Goals | Reachable with 0 / 1 / 2 lies | Lie 2 makes reachable | Lie 2 lowers LB |
|---|---|---|---|---|---|---|---|
| 8 | planted | 0.1 | 30 | 180 | 141 / 144 / 144 | 0 | 54 |
| 8 | planted | 0.4 | 30 | 180 | 171 / 171 / 171 | 0 | 29 |
| 8 | policy | 0.1 | 30 | 180 | 141 / 144 / 144 | 0 | 49 |
| 8 | policy | 0.4 | 30 | 180 | 171 / 171 / 171 | 0 | 21 |
| 8 | random | 0.1 | 30 | 180 | 144 / 145 / 145 | 0 | 43 |
| 8 | random | 0.4 | 30 | 180 | 167 / 168 / 168 | 0 | 21 |
| 16 | planted | 0.1 | 30 | 180 | 137 / 140 / 140 | 0 | 58 |
| 16 | planted | 0.4 | 30 | 180 | 158 / 159 / 160 | 1 | 42 |
| 16 | policy | 0.1 | 30 | 180 | 137 / 140 / 140 | 0 | 56 |
| 16 | policy | 0.4 | 30 | 180 | 158 / 159 / 160 | 1 | 37 |
| 16 | random | 0.1 | 30 | 180 | 141 / 144 / 146 | 2 | 36 |
| 16 | random | 0.4 | 30 | 180 | 160 / 162 / 163 | 1 | 30 |
