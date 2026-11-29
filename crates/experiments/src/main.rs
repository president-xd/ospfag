//! ospfag-exp: the experiments of the paper, their figures and the RESULTS.md report.
//!
//!   scaling      [--sizes 4 8 ... 256] [--seeds 10] [--events 30] [--full 6] [--mode planted]   RQ3
//!   ladder       [--sizes 8 16] [--seeds 30]                                                    RQ1, RQ5
//!   criticality  [--size 8] [--seeds 30]                                                        RQ4
//!   stress       [--seeds 10] [--networks 10] [--changes 1000]                                  exactness
//!   realmaps     [--inputs inputs/real] [--events 20] [--full 4] [--only TEXT]                 real maps and CVEs
//!   plots        figures from results/*.csv into results/figures/*.svg
//!   report       results/RESULTS.md from results/
//!   all          every experiment with its defaults, then plots and report
//!
//! Every run is single-threaded and writes meta.json (machine, date, parameters) next to its CSVs.

mod criticality;
mod ladder;
mod plots;
mod realmaps;
mod report;
mod scaling;
mod stress;
mod svg;
mod util;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        eprintln!("usage: ospfag-exp scaling|ladder|criticality|stress|realmaps|plots|report|all [options]");
        std::process::exit(2);
    };
    let rest = &args[1..];
    let r = match cmd.as_str() {
        "scaling" => scaling::run(rest),
        "ladder" => ladder::run(rest),
        "criticality" => criticality::run(rest),
        "stress" => stress::run(rest),
        "realmaps" => realmaps::run(rest),
        "plots" => plots::all(),
        "report" => report::write(),
        "all" => (|| {
            stress::run(&[])?;
            ladder::run(&[])?;
            criticality::run(&[])?;
            scaling::run(&[])?;
            realmaps::run(&[])?;
            plots::all()?;
            report::write()
        })(),
        c => Err(format!("unknown command {c}")),
    };
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
