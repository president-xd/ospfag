192 grid points x 10 seeds, 11520 goals. "Lies help" = first reached at C3 or C4, or cheaper at C3 than C2, or at C4 than C3. "Plain sum >= 2x" = the plain-sum (tree) cost at C3 is at least twice the pay-once upper bound (as a probability).

| Parameter | Value | Goals | Reached at all | Lies help | Plain sum >= 2x |
|---|---|---|---|---|---|
| sniff_p | 0.3 | 2880 | 79.0% | 29.0% | 24.9% |
| sniff_p | 0.5 | 2880 | 79.0% | 30.3% | 25.0% |
| sniff_p | 0.7 | 2880 | 79.0% | 30.7% | 25.3% |
| sniff_p | 0.9 | 2880 | 79.0% | 32.4% | 25.6% |
| lie_p | 0.5 | 5760 | 79.0% | 25.0% | 25.0% |
| lie_p | 0.95 | 5760 | 79.0% | 36.2% | 25.4% |
| login_p | 0.5 | 5760 | 79.0% | 29.4% | 25.0% |
| login_p | 0.95 | 5760 | 79.0% | 31.8% | 25.5% |
| weak_frac | 0.1 | 3840 | 80.0% | 36.5% | 15.4% |
| weak_frac | 0.25 | 3840 | 77.1% | 27.8% | 27.3% |
| weak_frac | 0.4 | 3840 | 80.0% | 27.5% | 32.9% |
| cleartext_frac | 0.5 | 5760 | 71.1% | 25.3% | 20.2% |
| cleartext_frac | 1 | 5760 | 86.9% | 35.9% | 30.3% |
| vuln_frac | 0.1 | 5760 | 69.4% | 42.5% | 35.7% |
| vuln_frac | 0.4 | 5760 | 88.6% | 18.7% | 14.8% |

Over the 192 grid points, the share of goals that lies help ranges from 3.3% to 61.7% (median 30.8%); it is zero at 0 points.

