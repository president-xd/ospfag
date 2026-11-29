# Lab runs: gen_a4_planted_s1_areas

Generated 2026-11-29 15:15:34 UTC by `ospfag-lab table gen_a4_planted_s1_areas` from `results/lab/gen_a4_planted_s1_areas/<scenario>/run<k>/summary.json` (Rust driver `ospfag-lab`). One row per run: `started` is the run's start (UTC), `conntrack` the lab's stateful-router mode, `model` the core's stateful rule when the run was predicted. Superseded runs are not in this folder.

| scenario | run | started (UTC) | routers | conntrack / model | status | conv. s | routes | reach ok | reach must | answers | mgmt | session ok | on-path | hijack | diffs (model bug / lab / timing) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| baseline | 1 | 2026-11-29 15:00:26 | frr | strict / per-connection | ok | 30.6 | 80/80 | 280/280 | 280/280 | 308/308 | 24/24 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| baseline | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| baseline__bird | 1 | 2026-11-29 15:08:07 | bird | strict / per-connection | ok | 26.6 | 80/80 | 280/280 | 280/280 | 308/308 | 24/24 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| baseline__bird | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| cost_A1_D1_1 | 1 | 2026-11-29 15:05:34 | frr | strict / per-connection | ok | 30.5+6.6 | 80/80 | 280/280 | 280/280 | 308/308 | 24/24 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| cost_A1_D1_1 | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| cost_A1_D1_1__bird | 1 | 2026-11-29 15:13:05 | bird | strict / per-connection | ok | 26.6+8.6 | 80/80 | 280/280 | 280/280 | 308/308 | 24/24 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| cost_A1_D1_1__bird | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| fail_A3_D2 | 1 | 2026-11-29 15:02:56 | frr | strict / per-connection | ok | 26.6+12.6 | 80/80 | 280/280 | 280/280 | 308/308 | 24/24 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| fail_A3_D2 | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| fail_A3_D2__bird | 1 | 2026-11-29 15:10:32 | bird | strict / per-connection | ok | 26.5+8.5 | 80/80 | 280/280 | 280/280 | 308/308 | 24/24 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| fail_A3_D2__bird | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
