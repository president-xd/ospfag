# Lab runs: areas_s3_a8_planted

Generated 2026-11-29 14:59:11 UTC by `ospfag-lab table areas_s3_a8_planted` from `results/lab/areas_s3_a8_planted/<scenario>/run<k>/summary.json` (Rust driver `ospfag-lab`). One row per run: `started` is the run's start (UTC), `conntrack` the lab's stateful-router mode, `model` the core's stateful rule when the run was predicted. Superseded runs are not in this folder.

| scenario | run | started (UTC) | routers | conntrack / model | status | conv. s | routes | reach ok | reach must | answers | mgmt | session ok | on-path | hijack | diffs (model bug / lab / timing) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| baseline | 1 | 2026-11-29 13:03:30 | frr | strict / per-connection | ok | 30.9 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| baseline | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| baseline__bird | 1 | 2026-11-29 13:49:09 | bird | strict / per-connection | ok | 25.9 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| baseline__bird | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| baseline__mixed | 1 | 2026-11-29 14:25:45 | mixed | strict / per-connection | ok | 26.8 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| baseline__mixed | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| cost_D2_A1_5 | 1 | 2026-11-29 13:07:40 | frr | strict / per-connection | ok | 25.4+7.5 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| cost_D2_A1_5 | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| cost_D2_A1_5__bird | 1 | 2026-11-29 13:53:25 | bird | strict / per-connection | ok | 27.1+12.4 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| cost_D2_A1_5__bird | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| cost_D2_A1_5__mixed | 1 | 2026-11-29 14:29:13 | mixed | strict / per-connection | ok | 28.8+8.8 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| cost_D2_A1_5__mixed | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| fail_A1_D1 | 1 | 2026-11-29 13:11:50 | frr | strict / per-connection | ok | 31.4+13.5 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| fail_A1_D1 | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| fail_A1_D1__bird | 1 | 2026-11-29 13:57:39 | bird | strict / per-connection | ok | 27.5+13.3 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| fail_A1_D1__bird | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| fail_A1_D1__mixed | 1 | 2026-11-29 14:33:29 | mixed | strict / per-connection | ok | 30.8+12.9 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| fail_A1_D1__mixed | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| fail_D1_C2 | 1 | 2026-11-29 13:16:20 | frr | strict / per-connection | ok | 31.1+13.5 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| fail_D1_C2 | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| fail_D1_C2__bird | 1 | 2026-11-29 14:01:42 | bird | strict / per-connection | ok | 29.4+13.1 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| fail_D1_C2__bird | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| fail_D1_C2__mixed | 1 | 2026-11-29 14:37:18 | mixed | strict / per-connection | ok | 31.1+8.9 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| fail_D1_C2__mixed | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| prefix_A5_dc1 | 1 | 2026-11-29 13:25:12 | frr | strict / per-connection | ok | 26.3+13.4 | 224/224 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 59/59 | 0 (0 / 0 / 0) |
| prefix_A5_dc1 | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| prefix_A5_dc1__bird | 1 | 2026-11-29 14:10:32 | bird | strict / per-connection | ok | 25.9+7.1 | 224/224 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 59/59 | 0 (0 / 0 / 0) |
| prefix_A5_dc1__bird | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| prefix_A5_dc1__mixed | 1 | 2026-11-29 14:45:24 | mixed | strict / per-connection | ok | 29.2+11.0 | 224/224 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 59/59 | 0 (0 / 0 / 0) |
| prefix_A5_dc1__mixed | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| prefix_A5_dc1__then__retreat | 1 | 2026-11-29 13:33:41 | frr | strict / per-connection | ok | 27.7+11.2+14.2 | 416/416 | 1320/1320 | 1320/1320 | 1520/1520 | 192/192 | 8/8 | 8/8 | 59/59 | 0 (0 / 0 / 0) |
| prefix_A5_dc1__then__retreat | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| prefix_A5_dc1__then__retreat__bird | 1 | 2026-11-29 14:19:42 | bird | strict / per-connection | ok | 26.7+8.7+14.7 | 416/416 | 1320/1320 | 1320/1320 | 1520/1520 | 192/192 | 8/8 | 8/8 | 59/59 | 0 (0 / 0 / 0) |
| prefix_A5_dc1__then__retreat__bird | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| prefix_A5_dc1__then__retreat__mixed | 1 | 2026-11-29 14:53:06 | mixed | strict / per-connection | ok | 26.9+12.9+12.8 | 416/416 | 1320/1320 | 1320/1320 | 1520/1520 | 192/192 | 8/8 | 8/8 | 59/59 | 0 (0 / 0 / 0) |
| prefix_A5_dc1__then__retreat__mixed | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| prefix_D1_office7 | 1 | 2026-11-29 13:29:21 | frr | strict / per-connection | ok | 25.4+11.3 | 224/224 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 55/55 | 0 (0 / 0 / 0) |
| prefix_D1_office7 | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| prefix_D1_office7__bird | 1 | 2026-11-29 14:15:01 | bird | strict / per-connection | ok | 21.0+6.9 | 224/224 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 55/55 | 0 (0 / 0 / 0) |
| prefix_D1_office7__bird | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| prefix_D1_office7__mixed | 1 | 2026-11-29 14:49:11 | mixed | strict / per-connection | ok | 27.1+11.3 | 224/224 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 55/55 | 0 (0 / 0 / 0) |
| prefix_D1_office7__mixed | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| withdraw_D2_C4 | 1 | 2026-11-29 13:20:38 | frr | strict / per-connection | ok | 27.3+35.6 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| withdraw_D2_C4 | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| withdraw_D2_C4__bird | 1 | 2026-11-29 14:05:55 | bird | strict / per-connection | ok | 27.2+45.3 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| withdraw_D2_C4__bird | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| withdraw_D2_C4__mixed | 1 | 2026-11-29 14:41:01 | mixed | strict / per-connection | ok | 26.9+44.8 | 192/192 | 660/660 | 660/660 | 760/760 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| withdraw_D2_C4__mixed | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
