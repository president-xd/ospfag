# Saved answers of the retired Python reference

The project was first written in Python and then ported to Rust. Before the Python version was deleted (2026-11-29), its answers on a fixed set of networks were saved here, so the Rust tests keep an independent cross-check (`crates/ospfag/tests/golden.rs`).

## What is here

| Files | Count | Made how (by the Python reference) |
|---|---|---|
| `nets/<name>.json` | 118 | The networks, exactly as the Python reference read them |
| `ladder_<name>.json` | 53 | The capability ladder C0 to C3 and F1 with `check_undo` on: for each goal and level, LB, UB, TREE, the scenario name and every attack step; and the first level reaching each goal |
| `trace_C1_<k>.json`, `trace_C2_<k>.json` | 40 | 25 random events per run, chosen on the current state: permanent link changes (cost 1 to 4 on one side, failure or repair, a one-sided withdrawal or its end), failure what-ifs and own-link lie what-ifs. After every event: every fact value under both cost rules (sum and max) and every goal's (LB, UB, TREE). Seeds 0 to 19 per level; every third run uses a company-style network, the others random small networks |
| `predict_<k>.json` | 25 | One change spec each (`fail`, `cost` or `withdraw`) and the lab prediction: routes, two-direction reach, management access, sessions |
| `index.json` | 1 | The names of the three groups |

The corpus for the ladder: the two worked examples, 40 random small networks (seeds 0 to 39, at most 6 routers), 9 company-style networks (3 seeds x 3 filter placements, 4 access routers), and 2 with 8 access routers.

## Known differences, and how the tests handle them

- **Upper bound of staged lie scenarios.** Rust pays a step that only sets up a network fact once per stage that uses it (UB_sep, `docs/proofs/theory.md` Theorem 6.5); Python paid it once overall. On this corpus no ladder result changes, and 8 of 2,502 traced lie results are 4 units (4 x 10^-6) higher. The test allows exactly this.
- **Stateful routers.** Python used a rule the real-router lab showed to be wrong (`results/lab/model_bugs.md`). The golden tests switch that old rule back on (`ospfag::reach::set_legacy_stateful`), so the rest of the engine is still compared exactly on all 118 networks. With the new rule, no saved ladder result and no saved prediction on this corpus changes.

The Python source that wrote these files (`tests/make_golden.py`, `src/ospfag/cli.py: record_trace`) was deleted with the rest of the Python version.
