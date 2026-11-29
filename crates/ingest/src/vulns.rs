//! `vulns`: build data/vuln_catalog.json, a list of real CVEs for each host service of the model.
//!
//! A CVE is listed for a service when one of its vulnerable NVD CPE entries (and, for products
//! that share the Windows CPE, its description) names a product that offers that service, and it
//! passes the filters below. Lists are ranked KEV first, then by EPSS. Every listed CVE carries
//! two step probabilities, one per rule (see P_RULES), so a network can be built with either.

use crate::fetch::read_meta;
use crate::util::{arg, json_bytes, root, write_file, HashReader, Manifest};
use flate2::read::GzDecoder;
use ospfag::model::{weight, SERVICES};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use sha2::Digest;
use std::io::{BufRead, BufReader};
use std::path::Path;

// ------------------------------------------------------------------ NVD JSON 2.0 (fields we use)

#[derive(Deserialize)]
struct Feed {
    #[serde(default)]
    timestamp: String,
    vulnerabilities: Vec<Wrap>,
}

#[derive(Deserialize)]
struct Wrap {
    cve: Cve,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cve {
    id: String,
    #[serde(default)]
    published: String,
    #[serde(default)]
    vuln_status: String,
    #[serde(default)]
    descriptions: Vec<Desc>,
    #[serde(default)]
    metrics: Metrics,
    #[serde(default)]
    configurations: Vec<Config>,
}

#[derive(Deserialize)]
struct Desc {
    lang: String,
    value: String,
}

#[derive(Deserialize, Default)]
struct Metrics {
    #[serde(rename = "cvssMetricV40", default)]
    v40: Vec<Metric>,
    #[serde(rename = "cvssMetricV31", default)]
    v31: Vec<Metric>,
    #[serde(rename = "cvssMetricV30", default)]
    v30: Vec<Metric>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metric {
    #[serde(rename = "type", default)]
    typ: String,
    cvss_data: CvssData,
    exploitability_score: Option<f64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CvssData {
    version: String,
    vector_string: String,
    base_score: f64,
    #[serde(default)]
    attack_vector: String,
    #[serde(default)]
    attack_complexity: String,
    #[serde(default)]
    privileges_required: String,
    #[serde(default)]
    user_interaction: String,
    #[serde(default)]
    confidentiality_impact: String,
    #[serde(default)]
    integrity_impact: String,
    #[serde(default)]
    vuln_confidentiality_impact: String,
    #[serde(default)]
    vuln_integrity_impact: String,
}

#[derive(Deserialize)]
struct Config {
    #[serde(default)]
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Node {
    #[serde(default)]
    cpe_match: Vec<CpeMatch>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CpeMatch {
    #[serde(default)]
    vulnerable: bool,
    criteria: String,
    #[serde(default)]
    version_start_including: Option<String>,
    #[serde(default)]
    version_start_excluding: Option<String>,
    #[serde(default)]
    version_end_including: Option<String>,
    #[serde(default)]
    version_end_excluding: Option<String>,
}

impl CpeMatch {
    /// (vendor:product, the version range) of a vulnerable CPE entry, in the form `versions` reads:
    /// an exact version (the CPE version, with its update part such as "p2" appended), or bounds.
    fn range(&self) -> Option<(String, Value)> {
        let parts: Vec<&str> = self.criteria.split(':').collect();
        if parts.len() < 7 {
            return None;
        }
        let vp = format!("{}:{}", parts[3], parts[4]);
        let mut exact = parts[5].to_string();
        if !["*", "-", ""].contains(&parts[6]) && exact != "*" && exact != "-" {
            exact += parts[6];
        }
        Some((vp.clone(), json!({"cpe": vp, "version": exact,
            "start_including": self.version_start_including, "start_excluding": self.version_start_excluding,
            "end_including": self.version_end_including, "end_excluding": self.version_end_excluding})))
    }
}

// ------------------------------------------------------------------ product rules

/// A product that offers a service. A CVE matches when a vulnerable CPE matches one of `cpe`
/// (vendor, product; `*` at either end of a pattern is a wildcard; an empty list means "any"),
/// its English description contains one of `desc` (case-insensitive; an empty list means "any")
/// and none of `not`. The description words cut CVEs that NVD lists under a product only because
/// it bundles a library (OpenSSL, curl, jackson-databind in Oracle MySQL; Heimdal in Samba), and
/// the exclusions drop client-side tools and other components that are not the network service.
struct Rule {
    service: &'static str,
    product: &'static str,
    cpe: &'static [(&'static str, &'static str)],
    desc: &'static [&'static str],
    not: &'static [&'static str],
}

const DB_NOT: &[&str] = &["client program", "client application", "installer", "psql", "sqlclient", "pg_dump", "connector"];

const RULES: &[Rule] = &[
    Rule { service: "http", product: "Apache HTTP Server", cpe: &[("apache", "http_server")], desc: &["apache", "httpd"], not: &[] },
    Rule { service: "http", product: "nginx", cpe: &[("f5", "nginx"), ("nginx", "nginx"), ("f5", "nginx_plus"), ("f5", "nginx_open_source")], desc: &["nginx"], not: &[] },
    Rule { service: "http", product: "Microsoft IIS", cpe: &[("microsoft", "internet_information_services")], desc: &["iis", "internet information services"], not: &[] },
    Rule { service: "http", product: "Microsoft IIS (HTTP.sys)", cpe: &[("microsoft", "windows*")], desc: &["http protocol stack", "http.sys"], not: &[] },
    Rule { service: "db", product: "PostgreSQL", cpe: &[("postgresql", "postgresql")], desc: &["postgres"], not: DB_NOT },
    Rule { service: "db", product: "MySQL", cpe: &[("oracle", "mysql"), ("mysql", "mysql"), ("oracle", "mysql_server")], desc: &["mysql"], not: DB_NOT },
    Rule { service: "db", product: "MariaDB", cpe: &[("mariadb", "mariadb")], desc: &["mariadb"], not: DB_NOT },
    Rule { service: "db", product: "Microsoft SQL Server", cpe: &[("microsoft", "sql_server")], desc: &["sql server"], not: DB_NOT },
    Rule { service: "db", product: "Oracle Database", cpe: &[("oracle", "database_server")], desc: &["oracle database"], not: DB_NOT },
    Rule { service: "login", product: "telnet service", cpe: &[("*", "*telnet*")], desc: &["telnet"], not: &[] },
    Rule { service: "login", product: "telnet service", cpe: &[], desc: &["telnetd", "telnet server", "telnet service", "telnet daemon"], not: &[] },
    Rule { service: "ssh", product: "OpenSSH", cpe: &[("openbsd", "openssh")], desc: &["sshd", "server"], not: &["ssh-agent", "ssh-add", "scp", "on the client"] },
    Rule { service: "smb", product: "Samba", cpe: &[("samba", "samba")], desc: &["samba"], not: &["kerberos", "netlogon", "heimdal", "kdc"] },
    Rule { service: "smb", product: "Windows SMB", cpe: &[("microsoft", "windows*")], desc: &["smb", "server message block"], not: &["smb client"] },
];

const FILTERS: [&str; 5] = [
    "has a CVSS v3.1, v3.0 or v4.0 metric (NVD Primary preferred; v3.1 > v3.0 > v4.0)",
    "attack vector NETWORK",
    "no privileges and no user interaction needed (PR:N, UI:N): the model's exploit step needs only network reach",
    "confidentiality and integrity impact HIGH (C:H/I:H, or VC:H/VI:H in v4): the step gives control of the host, not only a crash or a leak",
    "has an EPSS score in the snapshot",
];

const P_EPSS: &str = "p = the CVE's EPSS score as published in the snapshot (5 decimals, always > 0). No other transformation.";
const P_CVSS: &str = "p = min(1, ES / 3.9), rounded to 4 decimals, where ES is the CVSS v3.x exploitability sub-score \
    (8.22 x AV x AC x PR x UI; 3.9 is its maximum, shown rounded). NVD's value is used for v3.x; for a CVE with only a v4.0 \
    metric, ES is computed from its AV, AC, PR and UI with the v3.1 weights (UI:P and UI:A count as UI:R; AT is ignored) \
    and rounded up to one decimal as CVSS does. Under the catalogue filters (AV:N, PR:N, UI:N) this gives p = 1.0 for \
    AC:L and p = 0.5641 for AC:H, so this rule only separates easy from hard exploits.";
const CAVEAT: &str = "EPSS is the probability that exploitation activity against a CVE is observed in the wild in the next 30 \
    days, estimated over the whole Internet. It is not the probability that one attacker's attempt against one reachable \
    service succeeds, which is what the model's p means. It mixes attacker interest and exploit availability with \
    exploitability, it is low for unfashionable but easy bugs, and it changes daily. CVSS exploitability is closer in \
    meaning (how easy one attempt is) but is coarse and ignores whether a working exploit exists. Use either rule as a \
    ranking signal, report results under both, and do not read absolute attack probabilities from them.";

fn glob(pat: &str, s: &str) -> bool {
    match (pat.strip_prefix('*'), pat.strip_suffix('*')) {
        _ if pat == "*" => true,
        (Some(p), _) if p.ends_with('*') => s.contains(&p[..p.len() - 1]),
        (Some(p), _) => s.ends_with(p),
        (None, Some(p)) => s.starts_with(p),
        (None, None) => s == pat,
    }
}

fn rule_matches(r: &Rule, cpes: &[(String, String)], desc_lc: &str) -> bool {
    let cpe_ok = r.cpe.is_empty() || cpes.iter().any(|(v, p)| r.cpe.iter().any(|(pv, pp)| glob(pv, v) && glob(pp, p)));
    let desc_ok = r.desc.is_empty() || r.desc.iter().any(|k| desc_lc.contains(k));
    cpe_ok && desc_ok && !r.not.iter().any(|k| desc_lc.contains(k))
}

/// CVSS v3.1 Roundup: the smallest one-decimal number >= x.
fn roundup(x: f64) -> f64 {
    let i = (x * 100_000.0).round() as i64;
    if i % 10_000 == 0 { i as f64 / 100_000.0 } else { ((i / 10_000) + 1) as f64 / 10.0 }
}

fn exploitability(m: &Metric) -> f64 {
    if m.cvss_data.version.starts_with('3') {
        if let Some(e) = m.exploitability_score {
            return e;
        }
    }
    let d = &m.cvss_data;
    let av = match d.attack_vector.as_str() {
        "NETWORK" => 0.85,
        "ADJACENT_NETWORK" | "ADJACENT" => 0.62,
        "LOCAL" => 0.55,
        _ => 0.2,
    };
    let ac = if d.attack_complexity == "LOW" { 0.77 } else { 0.44 };
    let pr = match d.privileges_required.as_str() {
        "NONE" => 0.85,
        "LOW" => 0.62,
        _ => 0.27,
    };
    let ui = if d.user_interaction == "NONE" { 0.85 } else { 0.62 };
    roundup(8.22 * av * ac * pr * ui)
}

fn pick(m: &Metrics) -> Option<&Metric> {
    for list in [&m.v31, &m.v30, &m.v40] {
        if let Some(x) = list.iter().find(|x| x.typ == "Primary").or(list.first()) {
            return Some(x);
        }
    }
    None
}

/// Which filter (index into FILTERS) a CVE fails first, if any.
fn failed_filter(m: Option<&Metric>, has_epss: bool) -> Option<usize> {
    let Some(m) = m else { return Some(0) };
    let d = &m.cvss_data;
    if d.attack_vector != "NETWORK" {
        return Some(1);
    }
    if d.privileges_required != "NONE" || d.user_interaction != "NONE" {
        return Some(2);
    }
    let (c, i) = if d.version.starts_with('4') {
        (&d.vuln_confidentiality_impact, &d.vuln_integrity_impact)
    } else {
        (&d.confidentiality_impact, &d.integrity_impact)
    };
    if c != "HIGH" || i != "HIGH" {
        return Some(3);
    }
    if !has_epss {
        return Some(4);
    }
    None
}

fn round4(x: f64) -> f64 {
    (x * 10_000.0).round() / 10_000.0
}

fn truncate(s: &str, n: usize) -> String {
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() <= n { s } else { format!("{}...", s.chars().take(n).collect::<String>()) }
}

// ------------------------------------------------------------------ other inputs

struct Epss {
    model: String,
    date: String,
    rows: usize,
    map: HashMap<String, (f64, f64)>,
    min: f64,
}

fn load_epss(p: &Path) -> Result<Epss, String> {
    let f = std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let rd = BufReader::new(GzDecoder::new(BufReader::new(f)));
    let mut e = Epss { model: String::new(), date: String::new(), rows: 0, map: HashMap::new(), min: 1.0 };
    for line in rd.lines() {
        let line = line.map_err(|x| format!("{}: {x}", p.display()))?;
        if let Some(h) = line.strip_prefix('#') {
            for kv in h.split(',') {
                if let Some((k, v)) = kv.split_once(':') {
                    match k {
                        "model_version" => e.model = v.to_string(),
                        "score_date" => e.date = v.get(..10).unwrap_or(v).to_string(),
                        _ => {}
                    }
                }
            }
            continue;
        }
        let c: Vec<&str> = line.split(',').collect();
        if c.len() < 3 || c[0] == "cve" {
            continue;
        }
        let (Ok(s), Ok(pc)) = (c[1].parse::<f64>(), c[2].parse::<f64>()) else { continue };
        e.min = e.min.min(s);
        e.map.insert(c[0].to_string(), (s, pc));
        e.rows += 1;
    }
    if e.date.is_empty() {
        return Err(format!("{}: no score_date header", p.display()));
    }
    Ok(e)
}

struct Kev {
    version: String,
    released: String,
    map: HashMap<String, String>, // CVE -> dateAdded
}

fn load_kev(p: &Path) -> Result<Kev, String> {
    let t = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let v: Value = serde_json::from_str(&t).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut map = HashMap::new();
    for x in v["vulnerabilities"].as_array().ok_or("KEV: no vulnerabilities list")? {
        if let Some(id) = x["cveID"].as_str() {
            map.insert(id.to_string(), x["dateAdded"].as_str().unwrap_or("").to_string());
        }
    }
    Ok(Kev {
        version: v["catalogVersion"].as_str().unwrap_or("").to_string(),
        released: v["dateReleased"].as_str().unwrap_or("").to_string(),
        map,
    })
}

struct Cand {
    service: &'static str,
    entry: Value,
    in_kev: bool,
    epss: f64,
    base: f64,
    id: String,
}

// ------------------------------------------------------------------ the command

pub fn run(args: &[String]) -> Result<(), String> {
    let root = root(args)?;
    let per: usize = arg(args, "--per-service").map(|x| x.parse().map_err(|_| "bad --per-service")).transpose()?.unwrap_or(20);
    let man = Manifest::load(&root)?;
    let (epss_path, epss_e) = man.need(&root, "epss/current")?;
    let epss = load_epss(&epss_path)?;
    println!("EPSS {} ({} rows, model {}, smallest score {})", epss.date, epss.rows, epss.model, epss.min);
    let (kev_path, kev_e) = man.need(&root, "kev")?;
    let kev = load_kev(&kev_path)?;
    println!("KEV catalogue {} ({} CVEs)", kev.version, kev.map.len());

    let services: Vec<&str> = SERVICES.iter().map(|(n, _)| *n).filter(|n| *n != "mgmt").collect();
    let mut cands: Vec<Cand> = Vec::new();
    let mut matched: BTreeMap<&str, usize> = BTreeMap::new();
    let mut rejected: BTreeMap<&str, [usize; 5]> = BTreeMap::new();
    let mut nvd_inputs = Vec::new();
    let mut versions: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    let mut nvd_keys: Vec<String> = man.entries.iter().filter(|e| e.source == "nvd" && !e.key.ends_with(".meta")).map(|e| e.key.clone()).collect();
    nvd_keys.sort();
    nvd_keys.dedup();
    if nvd_keys.is_empty() {
        return Err("no NVD feeds recorded; run `ospfag-ingest fetch` first".into());
    }
    for key in &nvd_keys {
        let (p, e) = man.need(&root, key)?;
        let f = std::fs::File::open(&p).map_err(|x| format!("{}: {x}", p.display()))?;
        let mut br = BufReader::with_capacity(1 << 20, HashReader::new(GzDecoder::new(BufReader::new(f))));
        let feed: Feed = serde_json::from_reader(&mut br).map_err(|x| format!("{}: {x}", p.display()))?;
        std::io::copy(&mut br, &mut std::io::sink()).map_err(|x| x.to_string())?;
        let hr = br.into_inner();
        let size = hr.bytes;
        let sha = crate::util::hex(&hr.hash.finalize());
        let meta_check = match man.need(&root, &format!("{key}.meta")) {
            Ok((mp, _)) => {
                let m = read_meta(&mp)?;
                let ok_sha = m.get("sha256").is_some_and(|s| s.eq_ignore_ascii_case(&sha));
                let ok_size = m.get("size").and_then(|s| s.parse::<u64>().ok()) == Some(size);
                if ok_sha && ok_size {
                    "uncompressed SHA-256 and size match the .meta file".to_string()
                } else {
                    format!("MISMATCH with .meta (sha256 ok: {ok_sha}, size ok: {ok_size}); the feed may have been regenerated between downloads")
                }
            }
            Err(x) => format!("no .meta: {x}"),
        };
        let n = feed.vulnerabilities.len();
        for w in feed.vulnerabilities {
            let c = w.cve;
            if c.vuln_status == "Rejected" {
                continue;
            }
            let desc = c.descriptions.iter().find(|d| d.lang == "en").map(|d| d.value.as_str()).unwrap_or("");
            let desc_lc = desc.to_lowercase();
            let cpes: Vec<(String, String)> = c
                .configurations
                .iter()
                .flat_map(|cf| &cf.nodes)
                .flat_map(|nd| &nd.cpe_match)
                .filter(|m| m.vulnerable)
                .filter_map(|m| {
                    let parts: Vec<&str> = m.criteria.split(':').collect();
                    (parts.len() > 4).then(|| (parts[3].to_string(), parts[4].to_string()))
                })
                .collect();
            for svc in &services {
                let Some(rule) = RULES.iter().find(|r| r.service == *svc && rule_matches(r, &cpes, &desc_lc)) else { continue };
                *matched.entry(rule.service).or_default() += 1;
                let m = pick(&c.metrics);
                let ep = epss.map.get(&c.id).copied();
                if let Some(i) = failed_filter(m, ep.is_some()) {
                    rejected.entry(rule.service).or_insert([0; 5])[i] += 1;
                    continue;
                }
                let m = m.unwrap();
                let (es, pc) = ep.unwrap();
                let ex = exploitability(m);
                let p_cvss = round4((ex / 3.9).min(1.0));
                weight(es).map_err(|x| format!("{}: EPSS {x}", c.id))?;
                weight(p_cvss).map_err(|x| format!("{}: CVSS {x}", c.id))?;
                let kev_date = kev.map.get(&c.id).cloned();
                // version ranges of the vulnerable CPE entries of the matched product (every vulnerable
                // entry when the rule names no CPE)
                let mut ranges: Vec<Value> = Vec::new();
                for m in c.configurations.iter().flat_map(|cf| &cf.nodes).flat_map(|nd| &nd.cpe_match).filter(|m| m.vulnerable) {
                    if let Some((vp, r)) = m.range() {
                        let (v, p) = vp.split_once(':').unwrap();
                        if (rule.cpe.is_empty() || rule.cpe.iter().any(|(pv, pp)| glob(pv, v) && glob(pp, p))) && !ranges.contains(&r) {
                            ranges.push(r);
                        }
                    }
                }
                versions.entry(rule.service).or_default().push(json!({"id": c.id, "product": rule.product, "in_kev": kev_date.is_some(),
                    "p": {"epss": es, "cvss": p_cvss}, "ranges": ranges}));
                let entry = json!({
                    "id": c.id,
                    "product": rule.product,
                    "published": c.published.get(..10).unwrap_or(&c.published),
                    "cvss": {"version": m.cvss_data.version, "base_score": m.cvss_data.base_score,
                             "vector": m.cvss_data.vector_string, "attack_complexity": m.cvss_data.attack_complexity,
                             "exploitability": ex},
                    "epss": {"score": es, "percentile": pc, "date": epss.date},
                    "in_kev": kev_date.is_some(),
                    "kev_date_added": kev_date,
                    "p": {"epss": es, "cvss": p_cvss},
                    "summary": truncate(desc, 200),
                });
                cands.push(Cand { service: rule.service, entry, in_kev: kev_date.is_some(), epss: es, base: m.cvss_data.base_score, id: c.id.clone() });
            }
        }
        println!("{}: {n} CVEs; {meta_check}", e.file);
        nvd_inputs.push(json!({"file": e.file, "sha256": e.sha256, "feed_timestamp": feed.timestamp, "cves": n, "check": meta_check}));
    }

    cands.sort_by(|a, b| {
        b.in_kev.cmp(&a.in_kev)
            .then(b.epss.total_cmp(&a.epss))
            .then(b.base.total_cmp(&a.base))
            .then(a.id.cmp(&b.id))
    });
    let mut lists = Map::new();
    let mut counts = Map::new();
    let mut products = Map::new();
    for svc in &services {
        let all: Vec<&Cand> = cands.iter().filter(|c| c.service == *svc).collect();
        let listed: Vec<Value> = all.iter().take(per).map(|c| c.entry.clone()).collect();
        let rej = rejected.get(svc).copied().unwrap_or([0; 5]);
        let mut rj = Map::new();
        for (i, f) in FILTERS.iter().enumerate() {
            rj.insert(f.split(" (").next().unwrap().split(':').next().unwrap().to_string(), json!(rej[i]));
        }
        let listed_kev = listed.iter().filter(|e| e["in_kev"] == json!(true)).count();
        counts.insert(svc.to_string(), json!({
            "matched_product": matched.get(svc).copied().unwrap_or(0),
            "rejected_by_filter": rj,
            "eligible": all.len(),
            "eligible_in_kev": all.iter().filter(|c| c.in_kev).count(),
            "listed": listed.len(),
            "listed_in_kev": listed_kev,
        }));
        println!("{svc:<6} matched {:>5}, eligible {:>4} ({} in KEV), listed {} ({} in KEV)",
                 matched.get(svc).copied().unwrap_or(0), all.len(), all.iter().filter(|c| c.in_kev).count(), listed.len(), listed_kev);
        if listed.is_empty() {
            return Err(format!("no eligible CVE for service {svc}"));
        }
        lists.insert(svc.to_string(), Value::Array(listed));
        let mut pr: Vec<String> = Vec::new();
        for r in RULES.iter().filter(|r| r.service == *svc) {
            let cpe: Vec<String> = r.cpe.iter().map(|(v, p)| format!("{v}:{p}")).collect();
            let mut s = format!("{}: ", r.product);
            if !cpe.is_empty() {
                s += &format!("vulnerable CPE {}", cpe.join(" or "));
            }
            if !r.desc.is_empty() {
                s += &format!("{}description contains \"{}\"", if cpe.is_empty() { "" } else { " and " }, r.desc.join("\" or \""));
            }
            if !r.not.is_empty() {
                s += &format!(", but not \"{}\"", r.not.join("\" or \""));
            }
            pr.push(s);
        }
        products.insert(svc.to_string(), json!(pr));
    }
    let cat = json!({
        "description": "Real CVEs for each host service of the ospfag model, chosen from NVD by product, restricted to \
            remotely exploitable ones, ranked KEV first and then by EPSS. Built by `ospfag-ingest vulns` from the raw \
            files listed under inputs (see data/MANIFEST.md).",
        "inputs": {
            "nvd": nvd_inputs,
            "kev": {"file": kev_e.file, "sha256": kev_e.sha256, "catalogVersion": kev.version, "dateReleased": kev.released, "count": kev.map.len()},
            "epss": {"file": epss_e.file, "sha256": epss_e.sha256, "model_version": epss.model, "score_date": epss.date, "rows": epss.rows},
        },
        "selection": {
            "products": products,
            "filters": FILTERS,
            "ranking": "in KEV first, then EPSS score (high first), then CVSS base score, then CVE id",
            "per_service": per,
            "notes": "A CVE is assigned to a service by the first matching product rule of that service; it can appear under \
                two services. Rejected CVEs (vulnStatus Rejected) are skipped. The login service is the model's cleartext \
                login (TCP 23), so its products are telnet services.",
        },
        "p_rules": {"default": "epss", "epss": P_EPSS, "cvss": P_CVSS},
        "caveat": CAVEAT,
        "counts": counts,
        "services": lists,
    });
    let out = root.join("data").join("vuln_catalog.json");
    write_file(&out, &json_bytes(&cat))?;
    println!("wrote data/vuln_catalog.json");
    // every eligible CVE with its NVD version ranges, for `ospfag-ingest versions`
    let mut by_svc = Map::new();
    for (svc, mut list) in versions {
        list.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        by_svc.insert(svc.to_string(), Value::Array(list));
    }
    let ver = json!({
        "description": "Every eligible CVE of each host service (the filters of vuln_catalog.json) with the version ranges of its vulnerable NVD CPE entries for the matched product. Read by `ospfag-ingest versions`, which gives a service with a known product and version the best eligible CVE whose ranges include that version.",
        "inputs": cat["inputs"].clone(),
        "filters": FILTERS,
        "services": by_svc,
    });
    write_file(&root.join("data").join("vuln_versions.json"), &json_bytes(&ver))?;
    println!("wrote data/vuln_versions.json");
    Ok(())
}
