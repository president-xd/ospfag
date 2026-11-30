//! `attack`: check the ATT&CK techniques that `Analyzer::technique` gives attack steps against
//! MITRE's own data: the ATT&CK Enterprise v20.1 STIX bundle, downloaded by `fetch` (key
//! "attack/enterprise-20.1", pinned to a commit of mitre-attack/attack-stix-data, SHA-256 in
//! data/MANIFEST.md). Every technique the engine can give must exist in the bundle with exactly that
//! name, and be neither revoked nor deprecated. Writes data/attack_check.md.
//!
//! The techniques are taken from the engine itself: `technique` is asked for one step label of each
//! kind on the worked example (an exploit in the DMZ and in the office, a router take-over, a login,
//! a password read, an own-link lie, a prefix lie, a re-route).

use crate::util::{root, Manifest};
use ospfag::engine::Analyzer;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt::Write as _;

pub const KEY: &str = "attack/enterprise-20.1";

pub fn run(args: &[String]) -> Result<(), String> {
    let root = root(args)?;
    let man = Manifest::load(&root)?;
    let (path, e) = man.need(&root, KEY)?;
    let bundle: Value = serde_json::from_str(&std::fs::read_to_string(&path).map_err(|e| e.to_string())?)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    // technique id -> (name, revoked, deprecated) of every attack-pattern object
    let mut stix: BTreeMap<String, (String, bool, bool)> = BTreeMap::new();
    let mut version = String::new();
    for o in bundle["objects"].as_array().ok_or("STIX bundle without objects")? {
        if o["type"] == "x-mitre-collection" {
            version = o["x_mitre_version"].as_str().unwrap_or("").to_string();
        }
        if o["type"] != "attack-pattern" {
            continue;
        }
        let id = o["external_references"].as_array().into_iter().flatten()
            .find(|r| r["source_name"] == "mitre-attack")
            .and_then(|r| r["external_id"].as_str());
        if let Some(id) = id {
            stix.insert(id.to_string(), (o["name"].as_str().unwrap_or("").to_string(),
                                         o["revoked"].as_bool().unwrap_or(false), o["x_mitre_deprecated"].as_bool().unwrap_or(false)));
        }
    }
    let net = ospfag::model::load(&root.join("inputs").join("worked_example_ii.json").to_string_lossy())?;
    let an = Analyzer::new(&net, "C2");
    let labels = ["exploit CVE-W on W (http)", "exploit CVE-A on A (smb)", "take over R1 (weak-password)",
                  "log in to D (login) with the stolen password", "read the login password of A->D at R1",
                  "routing lie: R1: cost R1->R3 = 1", "routing lie: R1: advertise more-specific prefix of dc", "R1 re-routes A->D"];
    let mut used: BTreeMap<String, (String, Vec<&str>)> = BTreeMap::new();
    for l in labels {
        let (id, name) = an.technique(l).ok_or_else(|| format!("no technique for the step label {l:?}"))?;
        used.entry(id.to_string()).or_insert_with(|| (name.to_string(), Vec::new())).1.push(l);
    }
    let mut md = String::new();
    let _ = writeln!(md, "# ATT&CK techniques of the attack steps, checked against MITRE's STIX data\n");
    let _ = writeln!(md, "Written by `ospfag-ingest attack`. Data: `{}` (ATT&CK Enterprise, collection version {version}, \
                          {} bytes, SHA-256 `{}`, from {}).\n", e.file, e.bytes, e.sha256, e.final_url);
    let _ = writeln!(md, "| Technique | Name given by the engine | Name in the STIX data | Revoked | Deprecated | Agrees | Step labels asked |");
    let _ = writeln!(md, "|---|---|---|---|---|---|---|");
    let mut bad = 0;
    for (id, (name, ls)) in &used {
        let (sn, rv, dp) = stix.get(id).cloned().unwrap_or(("(missing)".into(), false, false));
        let ok = &sn == name && !rv && !dp;
        bad += (!ok) as usize;
        let _ = writeln!(md, "| {id} | {name} | {sn} | {} | {} | {} | {} |", if rv { "yes" } else { "no" }, if dp { "yes" } else { "no" },
                         if ok { "yes" } else { "NO" }, ls.join("; "));
    }
    let _ = writeln!(md, "\n{} techniques, {} disagree. The bundle has {} techniques and sub-techniques.", used.len(), bad, stix.len());
    std::fs::write(root.join("data").join("attack_check.md"), &md).map_err(|e| e.to_string())?;
    print!("{md}");
    if bad > 0 {
        return Err(format!("{bad} techniques disagree with the STIX data"));
    }
    Ok(())
}
