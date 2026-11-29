# Lab runs: stateful_example

Generated 2026-11-29 01:48:57 UTC by `ospfag-lab table stateful_example` from `results/lab/stateful_example/<scenario>/run<k>/summary.json` (Rust driver `ospfag-lab`). One row per run: `started` is the run's start (UTC), `conntrack` the lab's stateful-router mode, `model` the core's stateful rule when the run was predicted. Superseded runs are not in this folder.

| scenario | run | started (UTC) | conntrack / model | status | conv. s | routes | reach ok | reach must | answers | mgmt | session ok | on-path | hijack | diffs (model bug / lab / timing) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| baseline | 1 | 2026-11-29 01:35:32 | strict / per-connection | ok | 26.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| baseline | 2 | 2026-11-29 01:37:03 | strict / per-connection | ok | 26.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| baseline | 3 | 2026-11-29 01:38:35 | strict / per-connection | ok | 26.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| baseline | all | repeats identical: true (3 runs) | | | | | | | | | | | | |
| cost_R1_R2_1 | 1 | 2026-11-29 01:44:05 | strict / per-connection | ok | 26.3+6.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R2_1 | 2 | 2026-11-29 01:45:42 | strict / per-connection | ok | 26.3+6.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R2_1 | 3 | 2026-11-29 01:47:20 | strict / per-connection | ok | 26.3+6.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R2_1 | all | repeats identical: true (3 runs) | | | | | | | | | | | | |
| cost_R1_R4_20 | 1 | 2026-11-29 01:40:06 | strict / per-connection | ok | 26.3+6.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R4_20 | 2 | 2026-11-29 01:41:25 | strict / per-connection | ok | 26.3+6.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R4_20 | 3 | 2026-11-29 01:42:46 | strict / per-connection | ok | 26.3+6.3 | 12/12 | 30/30 | 30/30 | 39/39 | 6/6 | 3/3 | 3/3 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R4_20 | all | repeats identical: true (3 runs) | | | | | | | | | | | | |
