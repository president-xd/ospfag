# Lab runs: worked_example_ii

Generated 2026-11-29 08:09:29 UTC by `ospfag-lab table worked_example_ii` from `results/lab/worked_example_ii/<scenario>/run<k>/summary.json` (Rust driver `ospfag-lab`). One row per run: `started` is the run's start (UTC), `conntrack` the lab's stateful-router mode, `model` the core's stateful rule when the run was predicted. Superseded runs are not in this folder.

| scenario | run | started (UTC) | routers | conntrack / model | status | conv. s | routes | reach ok | reach must | answers | mgmt | session ok | on-path | hijack | diffs (model bug / lab / timing) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| baseline | 1 | 2026-11-29 01:48:57 | frr | strict / per-connection | ok | 22.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| baseline | 2 | 2026-11-29 01:50:11 | frr | strict / per-connection | ok | 26.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| baseline | 3 | 2026-11-29 01:51:29 | frr | strict / per-connection | ok | 26.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| baseline | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| baseline__bird | 1 | 2026-11-29 05:47:09 | bird | strict / per-connection | ok | 22.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| baseline__bird | 2 | 2026-11-29 05:48:22 | bird | strict / per-connection | ok | 22.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| baseline__bird | 3 | 2026-11-29 05:49:36 | bird | strict / per-connection | ok | 22.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| baseline__bird | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| baseline__docker_internal | 1 | 2026-11-29 02:15:01 | frr | strict / per-connection | failed | 120.3 | 0/8 | 20/60 | 20/60 | 24/65 | 4/4 | 0/1 | 0/1 | 0/0 | 131 (0 / 131 / 0) |
| baseline__docker_internal | all | repeats identical: true (1 runs) | | | | | | | | | | | | | |
| baseline__mixed | 1 | 2026-11-29 07:33:07 | mixed | strict / per-connection | ok | 22.2 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| baseline__mixed | 2 | 2026-11-29 07:34:18 | mixed | strict / per-connection | ok | 22.2 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| baseline__mixed | 3 | 2026-11-29 07:35:29 | mixed | strict / per-connection | ok | 22.2 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| baseline__mixed | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| cost_R1_R3_1 | 1 | 2026-11-29 01:52:46 | frr | strict / per-connection | ok | 26.2+6.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1 | 2 | 2026-11-29 01:54:02 | frr | strict / per-connection | ok | 26.3+6.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1 | 3 | 2026-11-29 01:55:17 | frr | strict / per-connection | ok | 26.3+6.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1 | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| cost_R1_R3_1__bird | 1 | 2026-11-29 05:50:49 | bird | strict / per-connection | ok | 22.2+8.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1__bird | 2 | 2026-11-29 05:52:01 | bird | strict / per-connection | ok | 22.2+8.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1__bird | 3 | 2026-11-29 05:53:13 | bird | strict / per-connection | ok | 22.3+8.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1__bird | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| cost_R1_R3_1__mixed | 1 | 2026-11-29 07:36:41 | mixed | strict / per-connection | ok | 22.2+8.2 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1__mixed | 2 | 2026-11-29 07:37:51 | mixed | strict / per-connection | ok | 22.2+6.2 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1__mixed | 3 | 2026-11-29 07:39:00 | mixed | strict / per-connection | ok | 22.2+6.2 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1__mixed | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| cost_R1_R3_1__then__retreat | 1 | 2026-11-29 05:06:40 | frr | strict / per-connection | ok | 26.3+6.3+6.3 | 16/16 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1__then__retreat | 2 | 2026-11-29 05:08:42 | frr | strict / per-connection | ok | 26.4+6.3+6.3 | 16/16 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1__then__retreat | 3 | 2026-11-29 05:10:46 | frr | strict / per-connection | ok | 26.3+6.3+6.3 | 16/16 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1__then__retreat | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| cost_R1_R3_1__then__retreat__bird | 1 | 2026-11-29 06:17:47 | bird | strict / per-connection | ok | 22.2+8.3+8.3 | 16/16 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1__then__retreat__bird | 2 | 2026-11-29 06:19:48 | bird | strict / per-connection | ok | 22.2+8.2+6.3 | 16/16 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1__then__retreat__bird | 3 | 2026-11-29 06:21:47 | bird | strict / per-connection | ok | 22.2+8.3+6.3 | 16/16 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1__then__retreat__bird | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| cost_R1_R3_1__then__retreat__mixed | 1 | 2026-11-29 08:03:33 | mixed | strict / per-connection | ok | 22.2+8.2+8.2 | 16/16 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1__then__retreat__mixed | 2 | 2026-11-29 08:05:32 | mixed | strict / per-connection | ok | 22.2+8.2+8.2 | 16/16 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1__then__retreat__mixed | 3 | 2026-11-29 08:07:31 | mixed | strict / per-connection | ok | 22.2+6.2+8.2 | 16/16 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | 0/0 | 0 (0 / 0 / 0) |
| cost_R1_R3_1__then__retreat__mixed | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| fail_R2_R3 | 1 | 2026-11-29 01:56:32 | frr | strict / per-connection | ok | 22.3+6.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| fail_R2_R3 | 2 | 2026-11-29 01:57:43 | frr | strict / per-connection | ok | 26.3+6.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| fail_R2_R3 | 3 | 2026-11-29 01:58:58 | frr | strict / per-connection | ok | 26.3+6.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| fail_R2_R3 | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| fail_R2_R3__bird | 1 | 2026-11-29 05:54:25 | bird | strict / per-connection | ok | 22.3+8.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| fail_R2_R3__bird | 2 | 2026-11-29 05:55:38 | bird | strict / per-connection | ok | 22.3+8.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| fail_R2_R3__bird | 3 | 2026-11-29 05:56:51 | bird | strict / per-connection | ok | 22.3+8.2 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| fail_R2_R3__bird | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| fail_R2_R3__mixed | 1 | 2026-11-29 07:40:08 | mixed | strict / per-connection | ok | 22.2+6.2 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| fail_R2_R3__mixed | 2 | 2026-11-29 07:41:17 | mixed | strict / per-connection | ok | 22.2+6.2 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| fail_R2_R3__mixed | 3 | 2026-11-29 07:42:26 | mixed | strict / per-connection | ok | 22.2+6.2 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| fail_R2_R3__mixed | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| prefix_R1_dc | 1 | 2026-11-29 02:05:42 | frr | strict / per-connection | ok | 26.3+10.3 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc | 2 | 2026-11-29 02:07:06 | frr | strict / per-connection | ok | 26.3+10.3 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc | 3 | 2026-11-29 02:08:31 | frr | strict / per-connection | ok | 26.4+10.4 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| prefix_R1_dc__bird | 1 | 2026-11-29 06:03:29 | bird | strict / per-connection | ok | 22.3+8.3 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc__bird | 2 | 2026-11-29 06:04:43 | bird | strict / per-connection | ok | 22.3+8.3 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc__bird | 3 | 2026-11-29 06:05:56 | bird | strict / per-connection | ok | 22.2+6.2 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc__bird | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| prefix_R1_dc__mixed | 1 | 2026-11-29 07:48:48 | mixed | strict / per-connection | ok | 22.2+12.2 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc__mixed | 2 | 2026-11-29 07:50:04 | mixed | strict / per-connection | ok | 22.2+12.2 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc__mixed | 3 | 2026-11-29 07:51:20 | mixed | strict / per-connection | ok | 22.2+12.2 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc__mixed | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| prefix_R1_dc__then__retreat | 1 | 2026-11-29 05:00:09 | frr | strict / per-connection | ok | 22.3+12.3+12.3 | 20/20 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc__then__retreat | 2 | 2026-11-29 05:02:20 | frr | strict / per-connection | ok | 26.3+12.3+6.3 | 20/20 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc__then__retreat | 3 | 2026-11-29 05:04:31 | frr | strict / per-connection | ok | 26.3+10.3+6.3 | 20/20 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc__then__retreat | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| prefix_R1_dc__then__retreat__bird | 1 | 2026-11-29 06:11:44 | bird | strict / per-connection | ok | 22.2+8.3+6.3 | 20/20 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc__then__retreat__bird | 2 | 2026-11-29 06:13:45 | bird | strict / per-connection | ok | 22.2+8.2+8.2 | 20/20 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc__then__retreat__bird | 3 | 2026-11-29 06:15:48 | bird | strict / per-connection | ok | 22.3+6.2+6.3 | 20/20 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc__then__retreat__bird | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| prefix_R1_dc__then__retreat__mixed | 1 | 2026-11-29 07:57:20 | mixed | strict / per-connection | ok | 22.2+12.2+8.2 | 20/20 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc__then__retreat__mixed | 2 | 2026-11-29 07:59:24 | mixed | strict / per-connection | ok | 22.2+12.2+8.2 | 20/20 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc__then__retreat__mixed | 3 | 2026-11-29 08:01:28 | mixed | strict / per-connection | ok | 22.2+12.2+8.2 | 20/20 | 120/120 | 120/120 | 130/130 | 8/8 | 2/2 | 2/2 | 17/17 | 0 (0 / 0 / 0) |
| prefix_R1_dc__then__retreat__mixed | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| prefix_R1_office | 1 | 2026-11-29 02:09:57 | frr | strict / per-connection | ok | 26.3+10.3 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 15/15 | 0 (0 / 0 / 0) |
| prefix_R1_office | 2 | 2026-11-29 02:11:41 | frr | strict / per-connection | ok | 22.3+12.3 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 15/15 | 0 (0 / 0 / 0) |
| prefix_R1_office | 3 | 2026-11-29 02:13:20 | frr | strict / per-connection | ok | 26.2+12.2 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 15/15 | 0 (0 / 0 / 0) |
| prefix_R1_office | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| prefix_R1_office__bird | 1 | 2026-11-29 06:07:08 | bird | strict / per-connection | ok | 22.3+8.2 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 15/15 | 0 (0 / 0 / 0) |
| prefix_R1_office__bird | 2 | 2026-11-29 06:08:39 | bird | strict / per-connection | ok | 22.2+8.3 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 15/15 | 0 (0 / 0 / 0) |
| prefix_R1_office__bird | 3 | 2026-11-29 06:10:12 | bird | strict / per-connection | ok | 22.2+8.3 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 15/15 | 0 (0 / 0 / 0) |
| prefix_R1_office__bird | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| prefix_R1_office__mixed | 1 | 2026-11-29 07:52:36 | mixed | strict / per-connection | ok | 22.2+12.2 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 15/15 | 0 (0 / 0 / 0) |
| prefix_R1_office__mixed | 2 | 2026-11-29 07:54:11 | mixed | strict / per-connection | ok | 22.2+12.2 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 15/15 | 0 (0 / 0 / 0) |
| prefix_R1_office__mixed | 3 | 2026-11-29 07:55:45 | mixed | strict / per-connection | ok | 22.2+12.2 | 12/12 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 15/15 | 0 (0 / 0 / 0) |
| prefix_R1_office__mixed | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| withdraw_R1_R2 | 1 | 2026-11-29 02:00:14 | frr | strict / per-connection | ok | 26.3+38.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| withdraw_R1_R2 | 2 | 2026-11-29 02:02:01 | frr | strict / per-connection | ok | 24.2+40.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| withdraw_R1_R2 | 3 | 2026-11-29 02:03:50 | frr | strict / per-connection | ok | 20.3+44.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| withdraw_R1_R2 | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| withdraw_R1_R2__bird | 1 | 2026-11-29 05:58:04 | bird | strict / per-connection | ok | 22.3+44.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| withdraw_R1_R2__bird | 2 | 2026-11-29 05:59:52 | bird | strict / per-connection | ok | 22.3+44.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| withdraw_R1_R2__bird | 3 | 2026-11-29 06:01:40 | bird | strict / per-connection | ok | 22.3+44.3 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| withdraw_R1_R2__bird | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| withdraw_R1_R2__mixed | 1 | 2026-11-29 07:43:35 | mixed | strict / per-connection | ok | 22.2+42.2 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| withdraw_R1_R2__mixed | 2 | 2026-11-29 07:45:19 | mixed | strict / per-connection | ok | 22.2+42.2 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| withdraw_R1_R2__mixed | 3 | 2026-11-29 07:47:04 | mixed | strict / per-connection | ok | 22.2+42.2 | 8/8 | 60/60 | 60/60 | 65/65 | 4/4 | 1/1 | 1/1 | 0/0 | 0 (0 / 0 / 0) |
| withdraw_R1_R2__mixed | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
