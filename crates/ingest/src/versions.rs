//! `versions`: give every host service with a known product and version the CVEs that NVD lists
//! for that version.
//!
//! A service may name its software as an NVD CPE "vendor:product" (for example "openbsd:openssh")
//! with a version (for example "8.5p1"). From data/vuln_versions.json (written by `vulns`: every CVE
//! that passes the catalogue filters, with the version ranges of its vulnerable CPE entries), the
//! CVEs whose product is that vendor:product and whose range includes that version apply to the
//! service. The attacker uses the best of them, so the service gets the one with the highest p
//! (under the chosen p rule; ties: in KEV first, then CVE id). A service whose version no eligible
//! CVE covers gets no vulnerability. Services without product and version keep what they have.
//!
//! Version order: numbers compare as numbers and letter parts as text, piece by piece ("7.2" <
//! "7.2p1" < "7.2p2" < "7.10"); other characters only separate pieces. An entry that needs another
//! product as well (an AND node, such as an application on a given operating system) is matched on
//! its vulnerable product alone, which can only add CVEs.

use crate::util::{arg, json_bytes, root, write_file};
use serde_json::{json, Value};
use std::cmp::Ordering;

#[derive(Debug, PartialEq)]
enum Piece {
    Num(u64),
    Text(String),
}

fn pieces(v: &str) -> Vec<Piece> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, out: &mut Vec<Piece>| {
        if !cur.is_empty() {
            out.push(match cur.parse::<u64>() {
                Ok(n) if cur.chars().all(|c| c.is_ascii_digit()) => Piece::Num(n),
                _ => Piece::Text(cur.to_lowercase()),
            });
            cur.clear();
        }
    };
    for ch in v.chars() {
        if ch.is_ascii_alphanumeric() {
            let switch = !cur.is_empty() && (cur.chars().last().unwrap().is_ascii_digit() != ch.is_ascii_digit());
            if switch {
                flush(&mut cur, &mut out);
            }
            cur.push(ch);
        } else {
            flush(&mut cur, &mut out);
        }
    }
    flush(&mut cur, &mut out);
    out
}

/// Natural version order (see the module comment).
pub fn cmp_version(a: &str, b: &str) -> Ordering {
    let (x, y) = (pieces(a), pieces(b));
    for (p, q) in x.iter().zip(y.iter()) {
        let o = match (p, q) {
            (Piece::Num(m), Piece::Num(n)) => m.cmp(n),
            (Piece::Text(s), Piece::Text(t)) => s.cmp(t),
            (Piece::Num(_), Piece::Text(_)) => Ordering::Greater,
            (Piece::Text(_), Piece::Num(_)) => Ordering::Less,
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    x.len().cmp(&y.len())
}

/// Does a CPE range entry (from vuln_versions.json) include version v?
pub fn in_range(r: &Value, v: &str) -> bool {
    let s = |k: &str| r[k].as_str().filter(|x| !x.is_empty());
    let exact = s("version").unwrap_or("*");
    let bounds = ["start_including", "start_excluding", "end_including", "end_excluding"].iter().any(|k| s(k).is_some());
    if exact != "*" && exact != "-" {
        return cmp_version(v, exact) == Ordering::Equal;
    }
    if !bounds {
        return true; // "*": every version; "-": the product has no versions, so every one
    }
    s("start_including").is_none_or(|b| cmp_version(v, b) != Ordering::Less)
        && s("start_excluding").is_none_or(|b| cmp_version(v, b) == Ordering::Greater)
        && s("end_including").is_none_or(|b| cmp_version(v, b) != Ordering::Greater)
        && s("end_excluding").is_none_or(|b| cmp_version(v, b) == Ordering::Less)
}

/// The eligible CVEs of a service that cover (product, version), best first.
pub fn matching<'a>(cat: &'a Value, service: &str, product: &str, version: &str, rule: &str) -> Vec<&'a Value> {
    let mut v: Vec<&Value> = cat["services"][service]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["ranges"].as_array().into_iter().flatten().any(|r| r["cpe"] == product && in_range(r, version)))
        .collect();
    v.sort_by(|a, b| {
        b["p"][rule].as_f64().unwrap_or(0.0).total_cmp(&a["p"][rule].as_f64().unwrap_or(0.0))
            .then(b["in_kev"].as_bool().cmp(&a["in_kev"].as_bool()))
            .then(a["id"].as_str().cmp(&b["id"].as_str()))
    });
    v
}

pub fn run(args: &[String]) -> Result<(), String> {
    let root = root(args)?;
    let net_path = args.first().filter(|a| !a.starts_with("--")).ok_or("usage: versions NET.json --out OUT.json [--p-rule epss|cvss]")?;
    let out = arg(args, "--out").ok_or("--out OUT.json is required")?;
    let rule = arg(args, "--p-rule").unwrap_or_else(|| "epss".into());
    if rule != "epss" && rule != "cvss" {
        return Err("--p-rule must be epss or cvss".into());
    }
    let cat_path = root.join("data").join("vuln_versions.json");
    let cat: Value = serde_json::from_str(&std::fs::read_to_string(&cat_path).map_err(|e| format!("{}: {e} (run `ospfag-ingest vulns`)", cat_path.display()))?)
        .map_err(|e| e.to_string())?;
    let mut net: Value = serde_json::from_str(&std::fs::read_to_string(net_path).map_err(|e| format!("{net_path}: {e}"))?).map_err(|e| e.to_string())?;
    ospfag::model::from_value(&net)?;
    let mut lines = Vec::new();
    for h in net["hosts"].as_array_mut().ok_or("no hosts")? {
        let hid = h["id"].as_str().unwrap_or("").to_string();
        for s in h["services"].as_array_mut().into_iter().flatten() {
            let (Some(prod), Some(ver)) = (s["product"].as_str().map(String::from), s["version"].as_str().map(String::from)) else { continue };
            let name = s["name"].as_str().unwrap_or("").to_string();
            let m = matching(&cat, &name, &prod, &ver, &rule);
            match m.first() {
                Some(best) => {
                    s["vuln"] = json!({"id": best["id"], "p": best["p"][&rule]});
                    lines.push(format!("{hid} {name} {prod} {ver}: {} eligible CVEs; best {} (p = {}{})", m.len(), best["id"].as_str().unwrap_or(""),
                                       best["p"][&rule], if best["in_kev"] == true { ", in KEV" } else { "" }));
                }
                None => {
                    s["vuln"] = Value::Null;
                    lines.push(format!("{hid} {name} {prod} {ver}: no eligible CVE covers this version"));
                }
            }
        }
    }
    if lines.is_empty() {
        return Err("no service names a product and a version".into());
    }
    ospfag::model::from_value(&net)?;
    write_file(std::path::Path::new(&out), &json_bytes(&net))?;
    for l in &lines {
        println!("{l}");
    }
    println!("wrote {out} (p rule {rule})");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_order() {
        let lt = |a: &str, b: &str| assert_eq!(cmp_version(a, b), Ordering::Less, "{a} < {b}");
        lt("7.2", "7.2p1");
        lt("7.2p1", "7.2p2");
        lt("7.2p2", "7.10");
        lt("2.4.9", "2.4.49");
        lt("4.5.9", "4.6.4");
        lt("9.3", "10.0");
        assert_eq!(cmp_version("2.4.49", "2.4.49"), Ordering::Equal);
        assert_eq!(cmp_version("8.5P1", "8.5p1"), Ordering::Equal);
    }

    #[test]
    fn ranges() {
        let r = json!({"cpe": "openbsd:openssh", "version": "*", "start_including": "8.5p1", "end_excluding": "9.8p1"});
        assert!(in_range(&r, "8.5p1") && in_range(&r, "9.7p1") && !in_range(&r, "9.8p1") && !in_range(&r, "8.4p1"));
        let e = json!({"cpe": "apache:http_server", "version": "2.4.49"});
        assert!(in_range(&e, "2.4.49") && !in_range(&e, "2.4.50"));
        let all = json!({"cpe": "x:y", "version": "*"});
        assert!(in_range(&all, "1.0"));
        let unversioned = json!({"cpe": "x:y_firmware", "version": "-"});
        assert!(in_range(&unversioned, "1.0"));
        let ex = json!({"cpe": "samba:samba", "version": "*", "start_excluding": "3.5.0", "end_including": "4.6.4"});
        assert!(!in_range(&ex, "3.5.0") && in_range(&ex, "4.5.9") && in_range(&ex, "4.6.4") && !in_range(&ex, "4.6.5"));
    }

    #[test]
    fn best_cve_first() {
        let cat = json!({"services": {"ssh": [
            {"id": "CVE-A", "in_kev": false, "p": {"epss": 0.1, "cvss": 1.0}, "ranges": [{"cpe": "openbsd:openssh", "version": "*", "end_excluding": "9.0"}]},
            {"id": "CVE-B", "in_kev": true, "p": {"epss": 0.5, "cvss": 0.5641}, "ranges": [{"cpe": "openbsd:openssh", "version": "*", "end_excluding": "8.0"}]},
            {"id": "CVE-C", "in_kev": false, "p": {"epss": 0.9, "cvss": 1.0}, "ranges": [{"cpe": "other:sshd", "version": "*"}]}]}});
        let ids = |v: Vec<&Value>| v.iter().map(|c| c["id"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!(ids(matching(&cat, "ssh", "openbsd:openssh", "7.4", "epss")), ["CVE-B", "CVE-A"]);
        assert_eq!(ids(matching(&cat, "ssh", "openbsd:openssh", "7.4", "cvss")), ["CVE-A", "CVE-B"]);
        assert_eq!(ids(matching(&cat, "ssh", "openbsd:openssh", "8.5", "epss")), ["CVE-A"]);
        assert!(matching(&cat, "ssh", "openbsd:openssh", "9.1", "epss").is_empty());
    }
}
