//! ospfag-ingest: real topology maps and vulnerability data for the OSPF-aware attack-graph analyzer.
//!
//!   fetch    [--refresh] [--nvd-from Y] [--nvd-to Y] [--only KEYPREFIX]
//!   vulns    [--per-service N]
//!   topology [--seeds 1,2] [--p-rule epss|cvss] [--out DIR]
//!   check    FILE...
//!   versions NET --out OUT [--p-rule epss|cvss]   CVEs of each service's product and version
//!   all      fetch, then vulns, then topology (default options)
//!
//! Run from the project root (or pass --root DIR). See crates/ingest/README.md.

mod check;
mod fetch;
mod topo;
mod util;
mod versions;
mod vulns;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().cloned().unwrap_or_default();
    let rest: &[String] = if args.is_empty() { &[] } else { &args[1..] };
    let r = match cmd.as_str() {
        "fetch" => fetch::run(rest),
        "vulns" => vulns::run(rest),
        "topology" => topo::run(rest),
        "check" => check::run(rest),
        "versions" => versions::run(rest),
        "all" => fetch::run(rest).and_then(|_| vulns::run(rest)).and_then(|_| topo::run(rest)),
        _ => Err("usage: ospfag-ingest fetch|vulns|topology|check|versions|all [options] (see crates/ingest/README.md)".into()),
    };
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
