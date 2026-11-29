# BL7: staged own-link lies in Differential Dataflow (sum rule)

Written by `bl-ddflow lies`. For each lie, DD gets the difference between the sigma0 rules and the sigma1 system of ospfag's staged batch (rules removed and added, plus the sigma0 privileges carried in as initial values), and must give the staged batch values; then the difference is taken back and DD must give sigma0 again. Times in ms; *ours* is a full what-if of the lie (`whatif_lie`: routing, reach, rules, both solvers, every goal, undo).

102 networks with lies, 476 lies: DD equal to the staged batch for 476, back to sigma0 exactly for 476.

| networks | lies | rules removed / added (median) | DD lie (median) | DD back (median) | ours, whole what-if (median) |
|---|---:|---:|---:|---:|---:|
| golden | 461 | 0 / 1 | 0.7946 | 0.7175 | 0.0408 |
| generated | 15 | 0 / 1 | 4.7437 | 4.0707 | 0.2570 |
