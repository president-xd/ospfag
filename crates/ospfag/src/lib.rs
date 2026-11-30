//! ospfag: OSPF-aware attack graphs with provably incremental updates.
//!
//! Library crate: the CLI (`src/main.rs`), the experiments, the lab driver and the baselines all
//! use this API. See BUILD_PLAN.md at the project root for the stable parts of it.

pub mod engine;
pub mod fx;
pub mod generate;
pub mod minlie;
pub mod model;
pub mod predict;
pub mod reach;
pub mod routing;
pub mod solver;
pub mod testgen;
pub mod trace;
