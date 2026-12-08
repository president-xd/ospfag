//! ospfag-exp: the experiments of the paper, their figures and the RESULTS.md report.
//!
//!   scaling      [--sizes 4 8 ... 256] [--seeds 10] [--events 30] [--full 6] [--mode planted]   RQ3
//!   ladder       [--sizes 8 16] [--seeds 30]                                                    RQ1, RQ5
//!   criticality  [--size 8] [--seeds 30]                                                        RQ4
//!   stress       [--seeds 10] [--networks 10] [--changes 1000] [--areas] [--all-routers]        exactness
//!   realmaps     [--inputs inputs/real] [--events 20] [--full 4] [--only TEXT]                 real maps and CVEs
//!   visibility   [--sizes 8 16] [--seeds 10]                 how much normal traffic the cheapest lie attacks break
//!   sensitivity  [--size 8] [--seeds 10]                     main findings over a grid of hand-set parameters
//!   exact        [--random 200] [--company 10]               true pay-once cost against the bracket (exact ILP)
//!   multilie     [--seeds 10] [--max-lies 2] [--sizes 4 8] [--modes planted policy] [--vuln 0.1] [--out NAME]
//!                [--workers 1 --worker 0]
//!                                                            plans with up to k lies, searched exhaustively (resumable)
//!   stateful     [--sizes 8 16] [--seeds 20]                 the same networks with stateful edge / data-centre firewalls
//!   prepared     [--sizes 8 16 32 64] [--seeds 3]            every router prepared: router weakness added or removed in place
//!   crossover    [--sizes 16 64 256] [--seeds 10]            batches of link changes: incremental against a rebuild, batch fallback
//!   bl6          [--sizes 4 8 16 32 64] [--seeds 10]         baseline BL6: Levner and Tsadikovich's AND/OR path algorithm
//!   minlie       [--sizes 8 16] [--seeds 10]                 the minimum lie (N3): fewest own links to re-cost, free and quiet
//!   scale        [--sizes 16 64 256] [--hosts 3 30 120 390] [--seeds 10]
//!                                                            up to 100,000 hosts: graph size, times, peak memory (child processes)
//!   plots        figures from results/*.csv into results/figures/*.svg
//!   report       results/RESULTS.md from results/
//!   all          every experiment with its defaults, then plots and report
//!
//! Every run is single-threaded and writes meta.json (machine, date, parameters) next to its CSVs.

mod bl6;
mod criticality;
mod crossover;
mod exact;
mod ladder;
mod minlie;
mod multilie;
mod plots;
mod prepared;
mod realmaps;
mod report;
mod scale;
mod scaling;
mod sensitivity;
mod stateful;
mod stress;
mod svg;
mod util;
mod visibility;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        eprintln!("usage: ospfag-exp scaling|ladder|criticality|stress|realmaps|visibility|sensitivity|exact|multilie|stateful|plots|report|all [options]");
        std::process::exit(2);
    };
    let rest = &args[1..];
    let r = match cmd.as_str() {
        "scaling" => scaling::run(rest),
        "ladder" => ladder::run(rest),
        "criticality" => criticality::run(rest),
        "stress" => stress::run(rest),
        "realmaps" => realmaps::run(rest),
        "visibility" => visibility::run(rest),
        "sensitivity" => sensitivity::run(rest),
        "exact" => exact::run(rest),
        "exact-ilp" => exact::ilp_main(rest),
        "multilie" => multilie::run(rest),
        "stateful" => stateful::run(rest),
        "prepared" => prepared::run(rest),
        "crossover" => crossover::run(rest),
        "bl6" => bl6::run(rest),
        "minlie" => minlie::run(rest),
        "scale" => scale::run(rest),
        "scale-one" => scale::one(rest),
        "plots" => plots::all(),
        "report" => report::write(),
        "all" => (|| {
            stress::run(&[])?;
            ladder::run(&[])?;
            criticality::run(&[])?;
            scaling::run(&[])?;
            realmaps::run(&[])?;
            visibility::run(&[])?;
            sensitivity::run(&[])?;
            exact::run(&[])?;
            multilie::run(&[])?;
            stateful::run(&[])?;
            prepared::run(&[])?;
            crossover::run(&[])?;
            minlie::run(&[])?;
            bl6::run(&[])?;
            scale::run(&[])?;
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
