OPT = the true pay-once optimum. Where LB = UB exactly the bracket gives it; otherwise two independent exact methods run: a branch and bound (node limit 3000000) and an integer program (stopped after 120 s); when both finish they agree. Gaps are relative to OPT in cost units (-ln probability). "=" allows a relative difference below 0.1% (the free steps of a plan each cost one millionth, so exact equality is rare). Gap columns are over the solved goals.

| Networks | Goals | Solved (bracket / both / B&B only / ILP only) | Unsolved | LB = UB | LB = OPT | UB = OPT | (UB - OPT) / OPT median / max | (OPT - LB) / OPT median / max | B&B time median / max (s) |
|---|---|---|---|---|---|---|---|---|---|
| company-a4-planted | 47 | 0 / 47 / 0 / 0 | 0 | 24 | 33 of 47 | 32 of 47 | 0.000 / 0.326 | 0.000 / 0.336 | 0.002 / 0.051 |
| company-a4-policy | 47 | 0 / 47 / 0 / 0 | 0 | 26 | 33 of 47 | 34 of 47 | 0.000 / 0.326 | 0.000 / 0.336 | 0.002 / 0.047 |
| company-a4-random | 49 | 0 / 49 / 0 / 0 | 0 | 49 | 49 of 49 | 49 of 49 | 0.000 / 0.000 | 0.000 / 0.000 | 0.001 / 0.014 |
| company-a8-planted | 52 | 0 / 47 / 1 / 0 | 4 | 21 | 36 of 48 | 25 of 48 | 0.000 / 0.389 | 0.000 / 0.219 | 0.011 / 0.449 |
| company-a8-policy | 52 | 0 / 46 / 2 / 0 | 4 | 21 | 36 of 48 | 25 of 48 | 0.000 / 0.389 | 0.000 / 0.222 | 0.009 / 0.453 |
| company-a8-random | 48 | 0 / 47 / 0 / 1 | 0 | 48 | 48 of 48 | 48 of 48 | 0.000 / 0.000 | 0.000 / 0.000 | 0.003 / 0.433 |
| random small networks | 431 | 0 / 431 / 0 / 0 | 0 | 431 | 431 of 431 | 431 of 431 | 0.000 / 0.000 | 0.000 / 0.000 | 0.000 / 0.001 |
| all | 726 | 0 / 714 / 3 / 1 | 8 | 620 | 666 of 718 | 644 of 718 | 0.000 / 0.389 | 0.000 / 0.336 | 0.000 / 0.453 |
