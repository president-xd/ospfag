# Lab runs: stateful_example

Generated 2026-11-29 07:33:07 UTC by `ospfag-lab table stateful_example` from `results/lab/stateful_example/<scenario>/run<k>/summary.json` (Rust driver `ospfag-lab`). One row per run: `started` is the run's start (UTC), `conntrack` the lab's stateful-router mode, `model` the core's stateful rule when the run was predicted. Superseded runs are not in this folder.

| scenario | run | started (UTC) | routers | conntrack / model | status | conv. s | routes | reach ok | reach must | answers | mgmt | session ok | on-path | hijack | diffs (model bug / lab / timing) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| baseline | 1 | 2026-11-29 01:35:32 | frr | strict / per-connection | ok | 26.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| baseline | 2 | 2026-11-29 01:37:03 | frr | strict / per-connection | ok | 26.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| baseline | 3 | 2026-11-29 01:38:35 | frr | strict / per-connection | ok | 26.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| baseline | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| baseline__bird | 1 | 2026-11-29 05:34:26 | bird | strict / per-connection | ok | 22.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| baseline__bird | 2 | 2026-11-29 05:35:52 | bird | strict / per-connection | ok | 22.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| baseline__bird | 3 | 2026-11-29 05:37:17 | bird | strict / per-connection | ok | 22.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| baseline__bird | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| baseline__mixed | 1 | 2026-11-29 07:20:39 | mixed | strict / per-connection | ok | 22.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| baseline__mixed | 2 | 2026-11-29 07:22:03 | mixed | strict / per-connection | ok | 22.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| baseline__mixed | 3 | 2026-11-29 07:23:26 | mixed | strict / per-connection | ok | 28.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| baseline__mixed | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| cost_R1_R2_1 | 1 | 2026-11-29 01:44:05 | frr | strict / per-connection | ok | 26.3+6.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R2_1 | 2 | 2026-11-29 01:45:42 | frr | strict / per-connection | ok | 26.3+6.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R2_1 | 3 | 2026-11-29 01:47:20 | frr | strict / per-connection | ok | 26.3+6.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R2_1 | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| cost_R1_R2_1__bird | 1 | 2026-11-29 05:42:28 | bird | strict / per-connection | ok | 22.3+8.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R2_1__bird | 2 | 2026-11-29 05:44:02 | bird | strict / per-connection | ok | 22.3+8.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R2_1__bird | 3 | 2026-11-29 05:45:36 | bird | strict / per-connection | ok | 22.3+8.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R2_1__bird | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| cost_R1_R2_1__mixed | 1 | 2026-11-29 07:28:30 | mixed | strict / per-connection | ok | 22.3+6.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R2_1__mixed | 2 | 2026-11-29 07:30:01 | mixed | strict / per-connection | ok | 28.3+6.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R2_1__mixed | 3 | 2026-11-29 07:31:37 | mixed | strict / per-connection | ok | 22.2+6.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R2_1__mixed | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| cost_R1_R4_20 | 1 | 2026-11-29 01:40:06 | frr | strict / per-connection | ok | 26.3+6.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R4_20 | 2 | 2026-11-29 01:41:25 | frr | strict / per-connection | ok | 26.3+6.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R4_20 | 3 | 2026-11-29 01:42:46 | frr | strict / per-connection | ok | 26.3+6.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R4_20 | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| cost_R1_R4_20__bird | 1 | 2026-11-29 05:38:42 | bird | strict / per-connection | ok | 22.3+8.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R4_20__bird | 2 | 2026-11-29 05:39:57 | bird | strict / per-connection | ok | 22.3+8.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R4_20__bird | 3 | 2026-11-29 05:41:12 | bird | strict / per-connection | ok | 22.3+8.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R4_20__bird | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| cost_R1_R4_20__mixed | 1 | 2026-11-29 07:24:56 | mixed | strict / per-connection | ok | 22.3+6.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R4_20__mixed | 2 | 2026-11-29 07:26:07 | mixed | strict / per-connection | ok | 22.3+6.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R4_20__mixed | 3 | 2026-11-29 07:27:19 | mixed | strict / per-connection | ok | 22.3+6.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R4_20__mixed | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
