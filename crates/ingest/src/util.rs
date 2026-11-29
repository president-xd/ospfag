//! Small helpers: hashing, UTC time, a seeded random stream, JSON output, the download manifest.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn sha256_file(p: &Path) -> Result<String, String> {
    let mut f = std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("{}: {e}", p.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

/// A reader that hashes everything read through it.
pub struct HashReader<R: Read> {
    pub inner: R,
    pub hash: Sha256,
    pub bytes: u64,
}

impl<R: Read> HashReader<R> {
    pub fn new(inner: R) -> Self {
        HashReader { inner, hash: Sha256::new(), bytes: 0 }
    }
}

impl<R: Read> Read for HashReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hash.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }
}

/// Current UTC time as ("YYYY-MM-DD", "YYYY-MM-DDTHH:MM:SSZ").
pub fn utc_now() -> (String, String) {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // civil_from_days (H. Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let date = format!("{y:04}-{m:02}-{d:02}");
    let ts = format!("{date}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60);
    (date, ts)
}

/// SplitMix64: a small, fixed random stream, so the same seed gives the same networks on every
/// machine and with every crate version.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// Uniform in [0, 1).
    pub fn random(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 * (1.0 / (1u64 << 53) as f64)
    }
    /// Uniform in 0..n (n > 0).
    pub fn below(&mut self, n: usize) -> usize {
        ((self.next_u64() as u128 * n as u128) >> 64) as usize
    }
    pub fn uniform(&mut self, a: f64, b: f64) -> f64 {
        a + (b - a) * self.random()
    }
    /// Uniform in a..=b.
    pub fn randint(&mut self, a: usize, b: usize) -> usize {
        a + self.below(b - a + 1)
    }
    pub fn choice<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
    /// k distinct elements, in the order drawn (partial Fisher-Yates).
    pub fn sample<T: Clone>(&mut self, xs: &[T], k: usize) -> Vec<T> {
        let mut v: Vec<T> = xs.to_vec();
        let k = k.min(v.len());
        for i in 0..k {
            let j = i + self.below(v.len() - i);
            v.swap(i, j);
        }
        v.truncate(k);
        v
    }
}

/// FNV-1a, used to derive a per-network random stream from (seed, network name).
pub fn fnv1a(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// JSON with one-space indentation (as the Python reference writes) and a final newline.
pub fn json_bytes(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    let fmt = serde_json::ser::PrettyFormatter::with_indent(b" ");
    let mut ser = serde_json::Serializer::with_formatter(&mut out, fmt);
    v.serialize(&mut ser).unwrap();
    out.push(b'\n');
    out
}

pub fn write_file(p: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    std::fs::write(p, bytes).map_err(|e| format!("{}: {e}", p.display()))
}

pub fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

pub fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

/// The project root: `--root DIR`, else the current directory (it must contain crates/ospfag).
pub fn root(args: &[String]) -> Result<PathBuf, String> {
    let r = PathBuf::from(arg(args, "--root").unwrap_or_else(|| ".".into()));
    if !r.join("crates").join("ospfag").is_dir() {
        return Err(format!("{} is not the project root (no crates/ospfag); run from the root or pass --root", r.display()));
    }
    Ok(r)
}

// ------------------------------------------------------------------------------------- manifest

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Entry {
    /// Stable name of the item, e.g. "nvd/2018" or "repetita/rf1221".
    pub key: String,
    pub source: String,
    /// URL requested.
    pub url: String,
    /// URL after redirects (the reproducible one for EPSS "current").
    pub final_url: String,
    /// Path relative to the project root, with forward slashes.
    pub file: String,
    pub downloaded_utc: String,
    pub bytes: u64,
    pub sha256: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Serialize, Deserialize, Default)]
pub struct Manifest {
    pub entries: Vec<Entry>,
}

impl Manifest {
    pub fn path(root: &Path) -> PathBuf {
        root.join("data").join("manifest.json")
    }
    pub fn load(root: &Path) -> Result<Manifest, String> {
        let p = Self::path(root);
        if !p.exists() {
            return Ok(Manifest::default());
        }
        let t = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        serde_json::from_str(&t).map_err(|e| format!("{}: {e}", p.display()))
    }
    pub fn save(&self, root: &Path) -> Result<(), String> {
        let v = serde_json::to_value(self).unwrap();
        write_file(&Self::path(root), &json_bytes(&v))
    }
    /// The newest entry for a key (entries are appended in download order).
    pub fn latest(&self, key: &str) -> Option<&Entry> {
        self.entries.iter().rev().find(|e| e.key == key)
    }
    /// Newest entry for a key, checked against the file on disk.
    pub fn need(&self, root: &Path, key: &str) -> Result<(PathBuf, Entry), String> {
        let e = self.latest(key).ok_or_else(|| format!("no download recorded for {key}; run `ospfag-ingest fetch` first"))?;
        let p = root.join(&e.file);
        let h = sha256_file(&p)?;
        if h != e.sha256 {
            return Err(format!("{}: SHA-256 differs from data/manifest.json; raw files must not be edited", e.file));
        }
        Ok((p, e.clone()))
    }
}
