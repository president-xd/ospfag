# Lab runs: gen_a16_planted_s1_areas

Generated 2026-11-29 22:10:20 UTC by `ospfag-lab table gen_a16_planted_s1_areas` from `results/lab/gen_a16_planted_s1_areas/<scenario>/run<k>/summary.json` (Rust driver `ospfag-lab`). One row per run: `started` is the run's start (UTC), `conntrack` the lab's stateful-router mode, `model` the core's stateful rule when the run was predicted. Superseded runs are not in this folder.

| scenario | run | started (UTC) | routers | conntrack / model | status | conv. s | routes | reach ok | reach must | answers | mgmt | session ok | on-path | hijack | diffs (model bug / lab / timing) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| baseline | 1 | 2026-11-29 20:55:31 | frr | strict / per-connection | ok | 36.9 | 520/520 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| baseline | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| baseline__bird | 1 | 2026-11-29 21:32:33 | bird | strict / per-connection | ok | 34.9 | 520/520 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| baseline__bird | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| cost_A3_D4_1 | 1 | 2026-11-29 21:11:20 | frr | strict / per-connection | ok | 26.9+6.8 | 520/520 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| cost_A3_D4_1 | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| cost_A3_D4_1__bird | 1 | 2026-11-29 21:48:04 | bird | strict / per-connection | ok | 34.9+6.8 | 520/520 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| cost_A3_D4_1__bird | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| cost_D3_A11_54 | 1 | 2026-11-29 21:16:24 | frr | strict / per-connection | ok | 30.9+6.9 | 520/520 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| cost_D3_A11_54 | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| cost_D3_A11_54__bird | 1 | 2026-11-29 21:53:18 | bird | strict / per-connection | ok | 34.9+8.9 | 520/520 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| cost_D3_A11_54__bird | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| fail_A7_D4 | 1 | 2026-11-29 21:05:58 | frr | strict / per-connection | ok | 36.9+12.9 | 520/520 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| fail_A7_D4 | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| fail_A7_D4__bird | 1 | 2026-11-29 21:42:50 | bird | strict / per-connection | ok | 26.8+16.8 | 520/520 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| fail_A7_D4__bird | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| fail_C1_C2 | 1 | 2026-11-29 21:00:40 | frr | strict / per-connection | ok | 30.8+12.9 | 520/520 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| fail_C1_C2 | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| fail_C1_C2__bird | 1 | 2026-11-29 21:37:38 | bird | strict / per-connection | ok | 30.9+10.8 | 520/520 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| fail_C1_C2__bird | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| prefix_D3_office9 | 1 | 2026-11-29 21:27:18 | frr | strict / per-connection | ok | 30.9+12.9 | 572/572 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 95/95 | 0 (0 / 0 / 0) |
| prefix_D3_office9 | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| prefix_D3_office9__bird | 1 | 2026-11-29 22:04:45 | bird | strict / per-connection | ok | 33.0+8.9 | 572/572 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 95/95 | 0 (0 / 0 / 0) |
| prefix_D3_office9__bird | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| withdraw_D4_C2 | 1 | 2026-11-29 21:21:33 | frr | strict / per-connection | ok | 30.9+42.9 | 520/520 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| withdraw_D4_C2 | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| withdraw_D4_C2__bird | 1 | 2026-11-29 21:58:42 | bird | strict / per-connection | ok | 27.0+45.0 | 520/520 | 1900/1900 | 1900/1900 | 2104/2104 | 200/200 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| withdraw_D4_C2__bird | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
