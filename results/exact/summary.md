OPT = the true pay-once optimum. Where LB = UB exactly the bracket gives it; otherwise two independent exact methods run: a branch and bound (node limit 3000000) and an integer program (stopped after 120 s); when both finish they agree. Gaps are relative to OPT in cost units (-ln probability). "=" allows a relative difference below 0.1% (the free steps of a plan each cost one millionth, so exact equality is rare). Gap columns are over the solved goals.

| Networks | Goals | Solved (bracket / both / B&B only / ILP only) | Unsolved | LB = UB | LB = OPT | UB = OPT | (UB - OPT) / OPT median / max | (OPT - LB) / OPT median / max | B&B time median / max (s) |
|---|---|---|---|---|---|---|---|---|---|
| company-a4-planted | 47 | 24 / 23 / 0 / 0 | 0 | 24 | 33 of 47 | 32 of 47 | 0.000 / 0.326 | 0.000 / 0.336 | 0.004 / 0.057 |
| company-a4-policy | 47 | 26 / 21 / 0 / 0 | 0 | 26 | 33 of 47 | 34 of 47 | 0.000 / 0.326 | 0.000 / 0.336 | 0.003 / 0.013 |
| company-a4-random | 49 | 49 / 0 / 0 / 0 | 0 | 49 | 49 of 49 | 49 of 49 | 0.000 / 0.000 | 0.000 / 0.000 | NaN / 0.000 |
| company-a8-planted | 52 | 21 / 27 / 0 / 0 | 4 | 21 | 36 of 48 | 25 of 48 | 0.000 / 0.389 | 0.000 / 0.219 | 0.018 / 0.381 |
| company-a8-policy | 52 | 21 / 27 / 0 / 0 | 4 | 21 | 36 of 48 | 25 of 48 | 0.000 / 0.389 | 0.000 / 0.222 | 0.016 / 0.392 |
| company-a8-random | 48 | 48 / 0 / 0 / 0 | 0 | 48 | 48 of 48 | 48 of 48 | 0.000 / 0.000 | 0.000 / 0.000 | NaN / 0.000 |
| random small networks | 431 | 431 / 0 / 0 / 0 | 0 | 431 | 431 of 431 | 431 of 431 | 0.000 / 0.000 | 0.000 / 0.000 | NaN / 0.000 |
| all | 726 | 620 / 98 / 0 / 0 | 8 | 620 | 666 of 718 | 644 of 718 | 0.000 / 0.389 | 0.000 / 0.336 | 0.007 / 0.392 |
