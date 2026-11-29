# Lab runs: pilot_s3_a12_planted

Generated 2026-11-29 02:44:22 UTC by `ospfag-lab table pilot_s3_a12_planted` from `results/lab/pilot_s3_a12_planted/<scenario>/run<k>/summary.json` (Rust driver `ospfag-lab`). One row per run: `started` is the run's start (UTC), `conntrack` the lab's stateful-router mode, `model` the core's stateful rule when the run was predicted. Superseded runs are not in this folder.

| scenario | run | started (UTC) | conntrack / model | status | conv. s | routes | reach ok | reach must | answers | mgmt | session ok | on-path | hijack | diffs (model bug / lab / timing) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| baseline | 1 | 2026-11-29 02:18:51 | strict / per-connection | ok | 30.6 | 336/336 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| baseline | 2 | 2026-11-29 02:23:02 | strict / per-connection | ok | 26.7 | 336/336 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| baseline | 3 | 2026-11-29 02:27:09 | strict / per-connection | ok | 30.7 | 336/336 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| baseline | all | repeats identical: true (3 runs) | | | | | | | | | | | | |
| prefix_A7_dc2 | 1 | 2026-11-29 02:31:19 | strict / per-connection | ok | 26.7+12.7 | 378/378 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2 | 2 | 2026-11-29 02:35:40 | strict / per-connection | ok | 32.7+10.7 | 378/378 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2 | 3 | 2026-11-29 02:40:04 | strict / per-connection | ok | 24.7+12.7 | 378/378 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2 | all | repeats identical: true (3 runs) | | | | | | | | | | | | |
