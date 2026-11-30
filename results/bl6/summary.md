BL6: the AND/OR path algorithm of Levner and Tsadikovich (Algorithms 2024, Algorithm 1) on our attack graphs (level C2), against our max-rule solver (every fact value), Knuth's method with a heap (max rule, from scratch) and our incremental what-if of a single link failure (medians over the seeds).

| Access routers | Routers | Facts | Rules | Differing facts | BL6 from scratch (ms) | Knuth from scratch (ms) | BL6 / Knuth | Our what-if (ms) |
|---|---|---|---|---|---|---|---|---|
| 4 | 11 | 283 | 416 | 0 | 0.037 | 0.022 | 2x | 0.056 |
| 8 | 17 | 539 | 779 | 0 | 0.061 | 0.039 | 2x | 0.103 |
| 16 | 27 | 1109 | 1817 | 0 | 0.129 | 0.080 | 2x | 0.127 |
| 32 | 47 | 2938 | 5115 | 0 | 0.367 | 0.207 | 2x | 0.199 |
| 64 | 87 | 10065 | 17588 | 0 | 1.622 | 0.743 | 2x | 0.432 |
