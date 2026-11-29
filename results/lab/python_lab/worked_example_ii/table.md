| scenario | run | status | conv. s | routes | reach ok | reach must | mgmt | session ok | on-path | diffs (model bug / lab / timing) |
|---|---|---|---|---|---|---|---|---|---|---|
| baseline | 1 | ok | 26.2 | 8/8 | 60/60 | 60/60 | 4/4 | 1/1 | 1/1 | 0 (0 / 0 / 0) |
| baseline | 2 | ok | 22.3 | 8/8 | 60/60 | 60/60 | 4/4 | 1/1 | 1/1 | 0 (0 / 0 / 0) |
| baseline | 3 | ok | 26.3 | 8/8 | 60/60 | 60/60 | 4/4 | 1/1 | 1/1 | 0 (0 / 0 / 0) |
| baseline | all | repeats identical: True (3 runs) | | | | | | | | |
| baseline__docker_internal | 1 | failed | 120.3 | 0/8 | 20/60 | 20/60 | 4/4 | 0/1 | 0/1 | 90 (0 / 90 / 0) |
| baseline__docker_internal | all | repeats identical: True (1 runs) | | | | | | | | |
| cost_R1_R3_1 | 1 | ok | 26.2+6.3 | 8/8 | 60/60 | 60/60 | 4/4 | 1/1 | 1/1 | 0 (0 / 0 / 0) |
| cost_R1_R3_1 | 2 | ok | 26.3+6.3 | 8/8 | 60/60 | 60/60 | 4/4 | 1/1 | 1/1 | 0 (0 / 0 / 0) |
| cost_R1_R3_1 | 3 | ok | 26.3+6.4 | 8/8 | 60/60 | 60/60 | 4/4 | 1/1 | 1/1 | 0 (0 / 0 / 0) |
| cost_R1_R3_1 | all | repeats identical: True (3 runs) | | | | | | | | |
| fail_R2_R3 | 1 | ok | 26.3+6.3 | 8/8 | 60/60 | 60/60 | 4/4 | 1/1 | 1/1 | 0 (0 / 0 / 0) |
| fail_R2_R3 | 2 | ok | 26.2+6.2 | 8/8 | 60/60 | 60/60 | 4/4 | 1/1 | 1/1 | 0 (0 / 0 / 0) |
| fail_R2_R3 | 3 | ok | 26.3+6.3 | 8/8 | 60/60 | 60/60 | 4/4 | 1/1 | 1/1 | 0 (0 / 0 / 0) |
| fail_R2_R3 | all | repeats identical: True (3 runs) | | | | | | | | |
| withdraw_R1_R2 | 1 | ok | 26.3+38.3 | 8/8 | 60/60 | 60/60 | 4/4 | 1/1 | 1/1 | 0 (0 / 0 / 0) |
| withdraw_R1_R2 | all | repeats identical: True (1 runs) | | | | | | | | |
