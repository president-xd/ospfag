# Lab runs: pilot_s3_a12_planted

Generated 2026-11-29 08:54:38 UTC by `ospfag-lab table pilot_s3_a12_planted` from `results/lab/pilot_s3_a12_planted/<scenario>/run<k>/summary.json` (Rust driver `ospfag-lab`). One row per run: `started` is the run's start (UTC), `conntrack` the lab's stateful-router mode, `model` the core's stateful rule when the run was predicted. Superseded runs are not in this folder.

| scenario | run | started (UTC) | routers | conntrack / model | status | conv. s | routes | reach ok | reach must | answers | mgmt | session ok | on-path | hijack | diffs (model bug / lab / timing) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| baseline | 1 | 2026-11-29 02:18:51 | frr | strict / per-connection | ok | 30.6 | 336/336 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| baseline | 2 | 2026-11-29 02:23:02 | frr | strict / per-connection | ok | 26.7 | 336/336 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| baseline | 3 | 2026-11-29 02:27:09 | frr | strict / per-connection | ok | 30.7 | 336/336 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| baseline | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| baseline__bird | 1 | 2026-11-29 06:23:46 | bird | strict / per-connection | ok | 26.6 | 336/336 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| baseline__bird | 2 | 2026-11-29 06:27:46 | bird | strict / per-connection | ok | 26.6 | 336/336 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| baseline__bird | 3 | 2026-11-29 06:31:46 | bird | strict / per-connection | ok | 26.6 | 336/336 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| baseline__bird | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| baseline__mixed | 1 | 2026-11-29 08:09:29 | mixed | strict / per-connection | ok | 26.6 | 336/336 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| baseline__mixed | 2 | 2026-11-29 08:13:25 | mixed | strict / per-connection | ok | 26.7 | 336/336 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| baseline__mixed | 3 | 2026-11-29 08:17:22 | mixed | strict / per-connection | ok | 26.7 | 336/336 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 0/0 | 0 (0 / 0 / 0) |
| baseline__mixed | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| prefix_A7_dc2 | 1 | 2026-11-29 02:31:19 | frr | strict / per-connection | ok | 26.7+12.7 | 378/378 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2 | 2 | 2026-11-29 02:35:40 | frr | strict / per-connection | ok | 32.7+10.7 | 378/378 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2 | 3 | 2026-11-29 02:40:04 | frr | strict / per-connection | ok | 24.7+12.7 | 378/378 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2 | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| prefix_A7_dc2__bird | 1 | 2026-11-29 06:47:11 | bird | strict / per-connection | ok | 26.7+6.7 | 378/378 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2__bird | 2 | 2026-11-29 06:51:18 | bird | strict / per-connection | ok | 26.6+8.6 | 378/378 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2__bird | 3 | 2026-11-29 06:55:25 | bird | strict / per-connection | ok | 26.6+8.6 | 378/378 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2__bird | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| prefix_A7_dc2__mixed | 1 | 2026-11-29 08:21:19 | mixed | strict / per-connection | ok | 28.6+6.6 | 378/378 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2__mixed | 2 | 2026-11-29 08:25:25 | mixed | strict / per-connection | ok | 26.6+6.6 | 378/378 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2__mixed | 3 | 2026-11-29 08:29:30 | mixed | strict / per-connection | ok | 26.6+6.6 | 378/378 | 1200/1200 | 1200/1200 | 1300/1300 | 96/96 | 4/4 | 4/4 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2__mixed | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| prefix_A7_dc2__then__retreat | 1 | 2026-11-29 05:12:48 | frr | strict / per-connection | ok | 30.9+10.8+6.8 | 714/714 | 2400/2400 | 2400/2400 | 2600/2600 | 192/192 | 8/8 | 8/8 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2__then__retreat | 2 | 2026-11-29 05:20:07 | frr | strict / per-connection | ok | 26.7+10.6+6.8 | 714/714 | 2400/2400 | 2400/2400 | 2600/2600 | 192/192 | 8/8 | 8/8 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2__then__retreat | 3 | 2026-11-29 05:27:18 | frr | strict / per-connection | ok | 26.7+12.7+6.6 | 714/714 | 2400/2400 | 2400/2400 | 2600/2600 | 192/192 | 8/8 | 8/8 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2__then__retreat | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| prefix_A7_dc2__then__retreat__bird | 1 | 2026-11-29 06:59:32 | bird | strict / per-connection | ok | 26.6+6.6+8.6 | 714/714 | 2400/2400 | 2400/2400 | 2600/2600 | 192/192 | 8/8 | 8/8 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2__then__retreat__bird | 2 | 2026-11-29 07:06:34 | bird | strict / per-connection | ok | 26.6+6.7+8.6 | 714/714 | 2400/2400 | 2400/2400 | 2600/2600 | 192/192 | 8/8 | 8/8 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2__then__retreat__bird | 3 | 2026-11-29 07:13:36 | bird | strict / per-connection | ok | 26.6+8.7+8.6 | 714/714 | 2400/2400 | 2400/2400 | 2600/2600 | 192/192 | 8/8 | 8/8 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2__then__retreat__bird | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
| prefix_A7_dc2__then__retreat__mixed | 1 | 2026-11-29 08:33:33 | mixed | strict / per-connection | ok | 28.6+8.6+8.7 | 714/714 | 2400/2400 | 2400/2400 | 2600/2600 | 192/192 | 8/8 | 8/8 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2__then__retreat__mixed | 2 | 2026-11-29 08:40:38 | mixed | strict / per-connection | ok | 28.6+6.6+8.7 | 714/714 | 2400/2400 | 2400/2400 | 2600/2600 | 192/192 | 8/8 | 8/8 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2__then__retreat__mixed | 3 | 2026-11-29 08:47:40 | mixed | strict / per-connection | ok | 26.6+6.6+6.6 | 714/714 | 2400/2400 | 2400/2400 | 2600/2600 | 192/192 | 8/8 | 8/8 | 81/81 | 0 (0 / 0 / 0) |
| prefix_A7_dc2__then__retreat__mixed | all | repeats identical: true (3 runs) | | | | | | | | | | | | | |
