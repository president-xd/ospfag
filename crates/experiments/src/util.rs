//! Shared helpers: argument parsing, CSV files, run metadata, medians and quantiles.
//! Every results folder records how it was made (meta.json), and every figure and table is made
//! from the raw CSV files, never from hand-typed numbers.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

pub fn results() -> PathBuf {
    root().join("results")
}

// ------------------------------------------------------------------ arguments
pub fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

pub fn num<T: std::str::FromStr>(args: &[String], name: &str, default: T) -> Result<T, String> {
    match arg(args, name) {
        None => Ok(default),
        Some(s) => s.parse().map_err(|_| format!("bad value for {name}: {s}")),
    }
}

/// `--sizes 4 8 16`: every value after the flag until the next flag.
pub fn list<T: std::str::FromStr>(args: &[String], name: &str, default: Vec<T>) -> Result<Vec<T>, String> {
    let Some(i) = args.iter().position(|a| a == name) else { return Ok(default) };
    args[i + 1..]
        .iter()
        .take_while(|a| !a.starts_with("--"))
        .map(|s| s.parse().map_err(|_| format!("bad value for {name}: {s}")))
        .collect()
}

// ------------------------------------------------------------------ CSV
/// One CSV row: (column, value) in column order.
#[derive(Clone, Default, Debug)]
pub struct Row(pub Vec<(String, String)>);

impl Row {
    pub fn new() -> Self {
        Row(Vec::new())
    }
    pub fn set(&mut self, k: &str, v: impl ToString) -> &mut Self {
        let v = v.to_string();
        match self.0.iter_mut().find(|(x, _)| x == k) {
            Some(e) => e.1 = v,
            None => self.0.push((k.to_string(), v)),
        }
        self
    }
    pub fn get(&self, k: &str) -> &str {
        self.0.iter().find(|(x, _)| x == k).map_or("", |(_, v)| v.as_str())
    }
    pub fn f(&self, k: &str) -> f64 {
        self.get(k).parse().unwrap_or(f64::NAN)
    }
    pub fn i(&self, k: &str) -> i64 {
        self.get(k).parse().unwrap_or(0)
    }
    pub fn has(&self, k: &str) -> bool {
        !self.get(k).is_empty()
    }
}

fn quote(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_string() }
}

pub fn write_csv(path: &Path, rows: &[Row]) -> Result<(), String> {
    std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
    let mut keys: Vec<String> = Vec::new();
    for r in rows {
        for (k, _) in &r.0 {
            if !keys.contains(k) {
                keys.push(k.clone());
            }
        }
    }
    let mut out = keys.iter().map(|k| quote(k)).collect::<Vec<_>>().join(",") + "\n";
    for r in rows {
        out += &(keys.iter().map(|k| quote(r.get(k))).collect::<Vec<_>>().join(",") + "\n");
    }
    std::fs::write(path, out).map_err(|e| format!("{}: {e}", path.display()))
}

fn split_line(line: &str) -> Vec<String> {
    let (mut out, mut cur, mut q, mut chars) = (Vec::new(), String::new(), false, line.chars().peekable());
    while let Some(c) = chars.next() {
        match (c, q) {
            ('"', true) if chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            ('"', _) => q = !q,
            (',', false) => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// Read a CSV written by `write_csv` (no newlines inside fields). None if the file is missing.
pub fn read_csv(path: &Path) -> Option<Vec<Row>> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    let keys = split_line(lines.next()?);
    Some(lines.filter(|l| !l.is_empty()).map(|l| Row(keys.iter().cloned().zip(split_line(l)).collect())).collect())
}

// ------------------------------------------------------------------ metadata
fn civil(days: i64) -> (i64, u32, u32) {
    // days since 1970-01-01 to (year, month, day), Howard Hinnant's algorithm
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + if m <= 2 { 1 } else { 0 }, m, d)
}

pub fn now_utc() -> String {
    let s = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    let (y, m, d) = civil(s.div_euclid(86_400));
    let t = s.rem_euclid(86_400);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", t / 3600, t / 60 % 60, t % 60)
}

pub fn machine() -> Value {
    let rustc = std::process::Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    json!({
        "date_utc": now_utc(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "processor": std::env::var("PROCESSOR_IDENTIFIER").unwrap_or_default(),
        "threads": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
        "rustc": rustc,
        "build": if cfg!(debug_assertions) { "debug" } else { "release" },
        "single_threaded": true,
    })
}

pub fn write_meta(folder: &Path, params: Value) -> Result<(), String> {
    std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
    let v = json!({"machine": machine(), "params": params});
    std::fs::write(folder.join("meta.json"), serde_json::to_string_pretty(&v).unwrap()).map_err(|e| e.to_string())
}

// ------------------------------------------------------------------ statistics
/// Linear-interpolation quantile of sorted data (the default of numpy and R type 7).
pub fn quantile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let p = q * (sorted.len() - 1) as f64;
    let (i, frac) = (p.floor() as usize, p - p.floor());
    if i + 1 < sorted.len() { sorted[i] * (1.0 - frac) + sorted[i + 1] * frac } else { sorted[i] }
}

pub fn sorted(mut v: Vec<f64>) -> Vec<f64> {
    v.retain(|x| !x.is_nan());
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v
}

pub fn median(v: Vec<f64>) -> f64 {
    quantile(&sorted(v), 0.5)
}

/// Spearman rank correlation with average ranks for ties; NaN if either side is constant.
pub fn spearman(x: &[f64], y: &[f64]) -> f64 {
    fn ranks(v: &[f64]) -> Vec<f64> {
        let mut order: Vec<usize> = (0..v.len()).collect();
        order.sort_by(|&a, &b| v[a].partial_cmp(&v[b]).unwrap());
        let mut r = vec![0.0; v.len()];
        let mut i = 0;
        while i < order.len() {
            let mut j = i;
            while j + 1 < order.len() && v[order[j + 1]] == v[order[i]] {
                j += 1;
            }
            for k in i..=j {
                r[order[k]] = (i + j) as f64 / 2.0;
            }
            i = j + 1;
        }
        r
    }
    let (rx, ry) = (ranks(x), ranks(y));
    let n = x.len() as f64;
    let (mx, my) = (rx.iter().sum::<f64>() / n, ry.iter().sum::<f64>() / n);
    let num: f64 = rx.iter().zip(&ry).map(|(a, b)| (a - mx) * (b - my)).sum();
    let den = (rx.iter().map(|a| (a - mx).powi(2)).sum::<f64>() * ry.iter().map(|b| (b - my).powi(2)).sum::<f64>()).sqrt();
    if den > 0.0 { num / den } else { f64::NAN }
}
