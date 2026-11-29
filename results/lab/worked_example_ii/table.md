# Lab runs: worked_example_ii

Generated 2026-11-29 02:18:49 UTC by `ospfag-lab table worked_example_ii` from `results/lab/worked_example_ii/<scenario>/run<k>/summary.json` (Rust driver `ospfag-lab`). One row per run: `started` is the run's start (UTC), `conntrack` the lab's stateful-router mode, `model` the core's stateful rule when the run was predicted. Superseded runs are not in this folder.

| scenario | run | started (UTC) | conntrack / model | status | conv. s | routes | reach ok | reach must | answers | mgmt | session ok | on-path | hijack | diffs (model bug / lab / timing) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| baseline | 1 | 2026-11-29 01:48:57 | strict / per-connection | ok | 22.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| baseline | 2 | 2026-11-29 01:50:11 | strict / per-connection | ok | 26.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| baseline | 3 | 2026-11-29 01:51:29 | strict / per-connection | ok | 26.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| baseline | all | repeats identical: true (3 runs) | | | | | | | | | | | | |
| baseline__docker_internal | 1 | 2026-11-29 02:15:01 | strict / per-connection | failed | 120.3 | 0/8 | 20/60 | 20/60 | 24/65 | 4/4 | 0/1 | 0/1 | 0/0 | 131 (0 / 131 / 0) |
| baseline__docker_internal | all | repeats identical: true (1 runs) | | | | | | | | | | | | |
| cost_R1_R3_1 | 1 | 2026-11-29 01:52:46 | strict / per-connection | ok | 26.2+6.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1 | 2 | 2026-11-29 01:54:02 | strict / per-connection | ok | 26.3+6.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1 | 3 | 2026-11-29 01:55:17 | strict / per-connection | ok | 26.3+6.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1 | all | repeats identical: true (3 runs) | | | | | | | | | | | | |
| fail_R2_R3 | 1 | 2026-11-29 01:56:32 | strict / per-connection | ok | 22.3+6.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| fail_R2_R3 | 2 | 2026-11-29 01:57:43 | strict / per-connection | ok | 26.3+6.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| fail_R2_R3 | 3 | 2026-11-29 01:58:58 | strict / per-connection | ok | 26.3+6.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| fail_R2_R3 | all | repeats identical: true (3 runs) | | | | | | | | | | | | |
| prefix_R1_dc | 1 | 2026-11-29 02:05:42 | strict / per-connection | ok | 26.3+10.3 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc | 2 | 2026-11-29 02:07:06 | strict / per-connection | ok | 26.3+10.3 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc | 3 | 2026-11-29 02:08:31 | strict / per-connection | ok | 26.4+10.4 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc | all | repeats identical: true (3 runs) | | | | | | | | | | | | |
| prefix_R1_office | 1 | 2026-11-29 02:09:57 | strict / per-connection | ok | 26.3+10.3 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 15/15 | 0 (0 / 0 / 0) |
| prefix_R1_office | 2 | 2026-11-29 02:11:41 | strict / per-connection | ok | 22.3+12.3 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 15/15 | 0 (0 / 0 / 0) |
| prefix_R1_office | 3 | 2026-11-29 02:13:20 | strict / per-connection | ok | 26.2+12.2 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 15/15 | 0 (0 / 0 / 0) |
| prefix_R1_office | all | repeats identical: true (3 runs) | | | | | | | | | | | | |
| withdraw_R1_R2 | 1 | 2026-11-29 02:00:14 | strict / per-connection | ok | 26.3+38.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| withdraw_R1_R2 | 2 | 2026-11-29 02:02:01 | strict / per-connection | ok | 24.2+40.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| withdraw_R1_R2 | 3 | 2026-11-29 02:03:50 | strict / per-connection | ok | 20.3+44.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| withdraw_R1_R2 | all | repeats identical: true (3 runs) | | | | | | | | | | | | |
