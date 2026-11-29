192 grid points x 10 seeds, 11520 goals. "Lies help" = first reached at C3 or C4, or cheaper at C3 than C2, or at C4 than C3. "Plain sum >= 2x" = the plain-sum (tree) cost at C3 is at least twice the pay-once upper bound (as a probability).

| Parameter | Value | Goals | Reached at all | Lies help | Plain sum >= 2x |
|---|---|---|---|---|---|
| sniff_p | 0.3 | 2880 | 79.0% | 29.0% | 29.0% |
| sniff_p | 0.5 | 2880 | 79.0% | 30.3% | 29.1% |
| sniff_p | 0.7 | 2880 | 79.0% | 30.7% | 29.5% |
| sniff_p | 0.9 | 2880 | 79.0% | 32.4% | 29.8% |
| lie_p | 0.5 | 5760 | 79.0% | 25.0% | 29.4% |
| lie_p | 0.95 | 5760 | 79.0% | 36.2% | 29.4% |
| login_p | 0.5 | 5760 | 79.0% | 29.4% | 29.1% |
| login_p | 0.95 | 5760 | 79.0% | 31.8% | 29.7% |
| weak_frac | 0.1 | 3840 | 80.0% | 36.5% | 15.4% |
| weak_frac | 0.25 | 3840 | 77.1% | 27.8% | 33.1% |
| weak_frac | 0.4 | 3840 | 80.0% | 27.5% | 39.6% |
| cleartext_frac | 0.5 | 5760 | 71.1% | 25.3% | 23.3% |
| cleartext_frac | 1 | 5760 | 86.9% | 35.9% | 35.4% |
| vuln_frac | 0.1 | 5760 | 69.4% | 42.5% | 42.7% |
| vuln_frac | 0.4 | 5760 | 88.6% | 18.7% | 16.0% |

Over the 192 grid points, the share of goals that lies help ranges from 3.3% to 61.7% (median 30.8%); it is zero at 0 points.

