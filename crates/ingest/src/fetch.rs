//! `fetch`: download every source, record provenance in data/manifest.json and data/MANIFEST.md.
//!
//! Files go to data/raw/<source>/<name>_<download date>.<ext> and are never changed afterwards.
//! A rerun checks each recorded file against its SHA-256 and downloads only what is missing.
//! GitHub sources are pinned to a commit, so they always come back byte for byte. The live feeds
//! (KEV, EPSS, NVD) change daily: a missing live file is re-downloaded, and if its content has
//! changed it is stored as a new dated snapshot (the old record stays in the manifest).
//! `--refresh` takes a new snapshot of the live feeds on purpose.

use crate::util::{arg, flag, root, sha256_file, utc_now, write_file, Entry, Manifest};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const REPETITA_COMMIT: &str = "9426854a948663a363b8afaad1417e95b188ec4d";
pub const ZOO_COMMIT: &str = "51118849b99534f01010d885d66321433a7eef9e";
/// mitre-attack/attack-stix-data at "chore(release): prepare ATT&CK 20.1" (2026-11-05).
pub const ATTACK_COMMIT: &str = "f59b03ecf828579d5f9e93683ce25b7e2e5fd9d7";
/// The six Rocketfuel ISP maps with inferred link weights in REPETITA (data/2016RocketFuelUCL).
pub const RF_ASES: [&str; 6] = ["1221", "1239", "1755", "3257", "3967", "6461"];
/// NVD yearly feeds taken by default (recent years only, as agreed).
pub const NVD_FROM: u32 = 2002;
pub const NVD_TO: u32 = 2026;
const UA: &str = "ospfag-ingest/0.1 (research data download)";

pub struct Item {
    pub key: String,
    pub source: &'static str,
    pub url: String,
    /// File-name stem; None = take it from the final URL (EPSS "current" redirects to a dated file).
    pub stem: Option<String>,
    pub ext: &'static str,
    pub live: bool,
}

pub fn items(nvd_from: u32, nvd_to: u32) -> Vec<Item> {
    let mut v = Vec::new();
    let rep = format!("https://raw.githubusercontent.com/svissicchio/Repetita/{REPETITA_COMMIT}");
    for asn in RF_ASES {
        v.push(Item {
            key: format!("repetita/rf{asn}"),
            source: "repetita",
            url: format!("{rep}/data/2016RocketFuelUCL/rf{asn}_real_hard.graph"),
            stem: Some(format!("rf{asn}_real_hard")),
            ext: "graph",
            live: false,
        });
    }
    v.push(Item { key: "repetita/README".into(), source: "repetita", url: format!("{rep}/README.md"),
                  stem: Some("README".into()), ext: "md", live: false });
    let zoo = format!("https://raw.githubusercontent.com/mroughan/InternetTopologyZoo/{ZOO_COMMIT}");
    v.push(Item { key: "zoo/graphml".into(), source: "topology-zoo", url: format!("{zoo}/graphml.tar.gz"),
                  stem: Some("graphml".into()), ext: "tar.gz", live: false });
    v.push(Item { key: "zoo/LICENSE".into(), source: "topology-zoo", url: format!("{zoo}/LICENSE"),
                  stem: Some("LICENSE".into()), ext: "txt", live: false });
    v.push(Item {
        key: crate::attack::KEY.into(),
        source: "mitre-attack",
        url: format!("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/{ATTACK_COMMIT}/enterprise-attack/enterprise-attack-20.1.json"),
        stem: Some("enterprise-attack-20.1".into()),
        ext: "json",
        live: false,
    });
    v.push(Item {
        key: "kev".into(),
        source: "kev",
        url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json".into(),
        stem: Some("known_exploited_vulnerabilities".into()),
        ext: "json",
        live: true,
    });
    v.push(Item {
        key: "epss/current".into(),
        source: "epss",
        url: "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz".into(),
        stem: None,
        ext: "csv.gz",
        live: true,
    });
    for y in nvd_from..=nvd_to {
        let base = format!("https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{y}");
        v.push(Item { key: format!("nvd/{y}.meta"), source: "nvd", url: format!("{base}.meta"),
                      stem: Some(format!("nvdcve-2.0-{y}")), ext: "meta", live: true });
        v.push(Item { key: format!("nvd/{y}"), source: "nvd", url: format!("{base}.json.gz"),
                      stem: Some(format!("nvdcve-2.0-{y}")), ext: "json.gz", live: true });
    }
    v
}

/// Licence or terms note per source (as stated by the source, see MANIFEST.md).
pub fn licence(source: &str) -> &'static str {
    match source {
        "repetita" => "REPETITA README states the framework is under the Apache License 2.0 (no LICENSE file at this commit). \
            The graphs are the Rocketfuel ISP maps with link weights inferred by Mahajan, Spring, Wetherall and Anderson \
            (IMW 2002); cite Spring et al., SIGCOMM 2002 and the REPETITA paper (Gay, Schaus, Vissicchio, arXiv:1710.08665).",
        "topology-zoo" => "Creative Commons Attribution 4.0 International (LICENSE file in the repository, downloaded alongside). \
            Cite Knight et al., The Internet Topology Zoo, IEEE JSAC 29(9), 2011.",
        "kev" => "CISA states the KEV catalogue is distributed under Creative Commons CC0 1.0 (cisagov/kev-data LICENSE); \
            use does not imply CISA/DHS endorsement. The JSON file itself states no licence.",
        "epss" => "FIRST / Empirical Security: scores are published daily, free of charge, with no registration; no explicit \
            licence is stated on first.org/epss/data. Cite Jacobs et al., EPSS. A score is a 30-day probability of \
            exploitation activity in the wild.",
        "mitre-attack" => "ATT&CK terms of use (attack.mitre.org/resources/legal-and-branding/terms-of-use/): MITRE grants a \
            non-exclusive, royalty-free license to use ATT&CK for research, development, and commercial purposes, provided \
            MITRE's copyright designation and the license are reproduced. (c) 2026 The MITRE Corporation. This work is \
            reproduced and distributed with the permission of The MITRE Corporation.",
        "nvd" => "NVD data is a US Government work. NVD's terms of use ask products to show: \"This product uses data from the \
            NVD API but is not endorsed or certified by the NVD.\"",
        _ => "",
    }
}

/// The HTTP client is the system curl (Windows 11 ships one with Schannel TLS). A Rust TLS stack
/// would need a C compiler or dlltool, which the default windows-gnu toolchain here does not have.
fn curl() -> String {
    let sys = r"C:\Windows\System32\curl.exe";
    if Path::new(sys).exists() { sys.to_string() } else { "curl".to_string() }
}

/// Download `url` to `tmp`. Returns (final URL after redirects, bytes, sha256).
fn download_once(url: &str, tmp: &Path) -> Result<(String, u64, String), String> {
    if let Some(d) = tmp.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let out = Command::new(curl())
        .args(["--silent", "--show-error", "--fail", "--location", "--max-redirs", "5", "--connect-timeout", "30",
               "--user-agent", UA, "--write-out", "%{url_effective}\n%{http_code}", "--output"])
        .arg(tmp)
        .arg(url)
        .output()
        .map_err(|e| format!("cannot run curl: {e}"))?;
    let info = String::from_utf8_lossy(&out.stdout).to_string();
    let mut lines = info.lines();
    let final_url = lines.next().unwrap_or(url).trim().to_string();
    let code = lines.next().unwrap_or("").trim().to_string();
    if !out.status.success() {
        return Err(format!("HTTP {code} for {url}: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let bytes = std::fs::metadata(tmp).map_err(|e| e.to_string())?.len();
    Ok((final_url, bytes, sha256_file(tmp)?))
}

fn download(url: &str, tmp: &Path) -> Result<(String, u64, String), String> {
    let mut last = String::new();
    for attempt in 1..=3 {
        match download_once(url, tmp) {
            Ok(x) => return Ok(x),
            Err(e) => {
                let _ = std::fs::remove_file(tmp);
                eprintln!("  attempt {attempt} failed: {e}");
                if e.contains("HTTP 4") {
                    return Err(e); // not worth retrying
                }
                last = e;
                std::thread::sleep(std::time::Duration::from_secs(5 * attempt));
            }
        }
    }
    Err(last)
}

fn rel(root: &Path, p: &Path) -> String {
    p.strip_prefix(root).unwrap_or(p).to_string_lossy().replace('\\', "/")
}

fn stem_of(it: &Item, final_url: &str) -> String {
    match &it.stem {
        Some(s) => s.clone(),
        None => {
            let base = final_url.rsplit('/').next().unwrap_or("download");
            base.strip_suffix(&format!(".{}", it.ext)).unwrap_or(base).to_string()
        }
    }
}

pub fn run(args: &[String]) -> Result<(), String> {
    let root = root(args)?;
    let refresh = flag(args, "--refresh");
    let from: u32 = arg(args, "--nvd-from").map(|x| x.parse().map_err(|_| "bad --nvd-from")).transpose()?.unwrap_or(NVD_FROM);
    let to: u32 = arg(args, "--nvd-to").map(|x| x.parse().map_err(|_| "bad --nvd-to")).transpose()?.unwrap_or(NVD_TO);
    let only: Option<String> = arg(args, "--only"); // key prefix, e.g. "nvd" or "repetita"
    let mut man = Manifest::load(&root)?;
    let mut failed: Vec<String> = Vec::new();
    for it in items(from, to) {
        if let Some(o) = &only {
            if !it.key.starts_with(o.as_str()) {
                continue;
            }
        }
        let dir = root.join("data").join("raw").join(it.source);
        let cur = man.latest(&it.key).cloned();
        if let Some(e) = &cur {
            let p = root.join(&e.file);
            if p.exists() && !(refresh && it.live) {
                let h = sha256_file(&p)?;
                if h != e.sha256 {
                    return Err(format!("{}: file on disk does not match its recorded SHA-256 (raw files must not be edited)", e.file));
                }
                println!("ok        {:<20} {} (SHA-256 matches)", it.key, e.file);
                continue;
            }
        }
        // Re-download a recorded file from its final URL (EPSS: the dated file, so it is reproducible).
        let url = match &cur {
            Some(e) if !refresh || !it.live => e.final_url.clone(),
            _ => it.url.clone(),
        };
        println!("download  {:<20} {url}", it.key);
        let tmp: PathBuf = dir.join(format!(".{}.part", it.key.replace('/', "_")));
        let (final_url, bytes, sha) = match download(&url, &tmp) {
            Ok(x) => x,
            Err(e) => {
                eprintln!("FAILED    {:<20} {e}", it.key);
                failed.push(format!("{}: {e}", it.key));
                continue;
            }
        };
        let (date, ts) = utc_now();
        if let Some(e) = &cur {
            if e.sha256 == sha {
                let p = root.join(&e.file);
                if p.exists() {
                    std::fs::remove_file(&tmp).map_err(|e| e.to_string())?;
                    println!("unchanged {:<20} same content as {}", it.key, e.file);
                } else {
                    std::fs::rename(&tmp, &p).map_err(|e| e.to_string())?;
                    println!("restored  {:<20} {} (SHA-256 matches the record)", it.key, e.file);
                }
                continue;
            }
            eprintln!("note      {:<20} content differs from the recorded {} (live feed); keeping a new dated snapshot", it.key, e.file);
        }
        let dest = dir.join(format!("{}_{date}.{}", stem_of(&it, &final_url), it.ext));
        if dest.exists() {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("{} already exists with other content; not overwriting a raw file", dest.display()));
        }
        std::fs::rename(&tmp, &dest).map_err(|e| e.to_string())?;
        let mut note = String::new();
        if it.source == "repetita" || it.source == "topology-zoo" || it.source == "mitre-attack" {
            note = "pinned to a git commit".into();
        }
        man.entries.push(Entry {
            key: it.key.clone(),
            source: it.source.to_string(),
            url: it.url.clone(),
            final_url,
            file: rel(&root, &dest),
            downloaded_utc: ts,
            bytes,
            sha256: sha,
            note,
        });
        man.save(&root)?;
        println!("saved     {:<20} {} ({bytes} bytes)", it.key, rel(&root, &dest));
    }
    check_nvd_meta(&root, &mut man)?;
    man.save(&root)?;
    write_markdown(&root, &man)?;
    println!("wrote data/manifest.json and data/MANIFEST.md ({} entries)", man.entries.len());
    if !failed.is_empty() {
        return Err(format!("{} downloads failed:\n  {}", failed.len(), failed.join("\n  ")));
    }
    Ok(())
}

/// Parse an NVD .meta file (key:value lines).
pub fn read_meta(p: &Path) -> Result<std::collections::BTreeMap<String, String>, String> {
    let t = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(t.lines()
        .filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string())))
        .collect())
}

/// Compare each NVD feed's size with the gzSize in its .meta file and note the result.
fn check_nvd_meta(root: &Path, man: &mut Manifest) -> Result<(), String> {
    let keys: Vec<String> = man.entries.iter().filter(|e| e.source == "nvd" && !e.key.ends_with(".meta")).map(|e| e.key.clone()).collect();
    for k in keys {
        let Some(meta) = man.latest(&format!("{k}.meta")).cloned() else { continue };
        if !root.join(&meta.file).exists() {
            continue;
        }
        let m = read_meta(&root.join(&meta.file))?;
        let i = man.entries.iter().rposition(|e| e.key == k).unwrap();
        let gz: Option<u64> = m.get("gzSize").and_then(|x| x.parse().ok());
        let e = &mut man.entries[i];
        let note = match gz {
            Some(g) if g == e.bytes => format!("gzSize matches {}", meta.file.rsplit('/').next().unwrap()),
            Some(g) => format!("WARNING: {} bytes but .meta says gzSize {g} (feed regenerated between the two downloads?)", e.bytes),
            None => "no gzSize in .meta".into(),
        };
        if !e.note.contains("gzSize") {
            e.note = note;
        }
    }
    Ok(())
}

fn human(b: u64) -> String {
    if b >= 1 << 20 {
        format!("{:.1} MiB", b as f64 / (1u64 << 20) as f64)
    } else if b >= 1 << 10 {
        format!("{:.1} KiB", b as f64 / 1024.0)
    } else {
        format!("{b} B")
    }
}

pub fn write_markdown(root: &Path, man: &Manifest) -> Result<(), String> {
    let mut s = String::new();
    s.push_str("# Data manifest\n\n");
    s.push_str("Every downloaded file, with where it came from, when, its size and SHA-256. Generated by \
        `ospfag-ingest fetch` from `data/manifest.json`; do not edit by hand.\n\n");
    s.push_str("- Raw files live in `data/raw/<source>/` as `<name>_<download date>.<ext>` and are never edited.\n");
    s.push_str("- Rerun `target/ingest/release/ospfag-ingest fetch` (from the project root) to check every hash and \
        download anything missing. GitHub sources are pinned to a commit and come back byte for byte. KEV, EPSS and NVD \
        are live feeds: a missing file is re-downloaded (EPSS from its dated URL, which is stable), and if the content \
        changed it is kept as a new dated snapshot. `fetch --refresh` takes new snapshots of the live feeds.\n");
    s.push_str(&format!("- Pinned commits: REPETITA `{REPETITA_COMMIT}`, Internet Topology Zoo `{ZOO_COMMIT}`, \
        ATT&CK STIX data (mitre-attack/attack-stix-data) `{ATTACK_COMMIT}`.\n\n"));
    let total: u64 = man.entries.iter().map(|e| e.bytes).sum();
    s.push_str(&format!("Total: {} files, {}.\n\n", man.entries.len(), human(total)));
    for src in ["repetita", "topology-zoo", "mitre-attack", "kev", "epss", "nvd"] {
        let rows: Vec<&Entry> = man.entries.iter().filter(|e| e.source == src).collect();
        if rows.is_empty() {
            continue;
        }
        s.push_str(&format!("## {src}\n\nLicence / terms: {}\n\n", licence(src)));
        s.push_str("| File | URL | Downloaded (UTC) | Size (bytes) | SHA-256 | Note |\n|---|---|---|---|---|---|\n");
        for e in rows {
            let url = if e.final_url != e.url { format!("{} (redirected from {})", e.final_url, e.url) } else { e.url.clone() };
            s.push_str(&format!("| `{}` | {} | {} | {} | `{}` | {} |\n", e.file, url, e.downloaded_utc, e.bytes, e.sha256, e.note));
        }
        s.push('\n');
    }
    write_file(&root.join("data").join("MANIFEST.md"), s.as_bytes())
}
