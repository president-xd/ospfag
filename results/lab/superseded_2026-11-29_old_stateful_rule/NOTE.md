# Superseded lab runs (2026-11-29, 00:04-01:18 UTC)

First set of runs of the Rust driver, before the core's stateful rule was fixed. Predictions used
the retired rule (a stateful router blocks only replies of connections it did not carry; must-reach
and on-path over the union of forward paths). Lab conntrack modes then: `model` (today's
`--conntrack replies-only`, the default at the time) and `strict` (directories
`*__strict_conntrack`, today's default). These runs found the two differences written up in
`results/lab/model_bugs.md`. The `table.md` files here show these runs only; the current runs are
in `results/lab/<net>/`.
