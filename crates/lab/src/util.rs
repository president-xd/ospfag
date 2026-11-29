//! Small helpers: the docker CLI, tar streams for `docker cp`, a parallel map, logging, IPv4
//! prefixes and CSV.

use std::fs::File;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub type Res<T> = Result<T, String>;

// ------------------------------------------------------------------ logging
static LOGS: Mutex<Vec<(usize, File)>> = Mutex::new(Vec::new());
static LOG_ID: AtomicUsize = AtomicUsize::new(0);

/// UTC wall-clock time, HH:MM:SS.
pub fn clock() -> String {
    let s = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) % 86400;
    format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
}

/// UTC date and time, "YYYY-MM-DD HH:MM:SS" (civil date from days since 1970, Howard Hinnant's algorithm).
pub fn utc_now() -> String {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    let (days, secs) = (t.div_euclid(86400), t.rem_euclid(86400));
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", secs / 3600, (secs / 60) % 60, secs % 60)
}

pub fn log(msg: &str) {
    let line = format!("{} {msg}", clock());
    println!("{line}");
    let _ = std::io::stdout().flush();
    for (_, f) in LOGS.lock().unwrap().iter_mut() {
        let _ = writeln!(f, "{line}");
        let _ = f.flush();
    }
}

/// Copy every log line into `f` until the returned id is passed to `log_remove`.
pub fn log_add(f: File) -> usize {
    let id = LOG_ID.fetch_add(1, Ordering::SeqCst);
    LOGS.lock().unwrap().push((id, f));
    id
}

pub fn log_remove(id: usize) {
    LOGS.lock().unwrap().retain(|(i, _)| *i != id);
}

// ------------------------------------------------------------------ docker CLI
pub struct Out {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Run the docker CLI with byte pipes (no newline translation), optional stdin and a time limit.
pub fn docker_full(args: &[&str], input: Option<&[u8]>, check: bool, timeout: Duration) -> Res<Out> {
    let mut child = Command::new("docker")
        .args(args)
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run docker: {e}"))?;
    let mut so = child.stdout.take().unwrap();
    let mut se = child.stderr.take().unwrap();
    let to = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = so.read_to_end(&mut b);
        b
    });
    let te = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = se.read_to_end(&mut b);
        b
    });
    if let Some(data) = input {
        let mut si = child.stdin.take().unwrap();
        let data = data.to_vec();
        std::thread::spawn(move || {
            let _ = si.write_all(&data);
        });
    }
    let t0 = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait().map_err(|e| e.to_string())? {
            break st;
        }
        if t0.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("docker {} timed out after {:?}", short(args), timeout));
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let out = Out {
        code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&to.join().unwrap_or_default()).into_owned(),
        stderr: String::from_utf8_lossy(&te.join().unwrap_or_default()).into_owned(),
    };
    if check && out.code != 0 {
        return Err(format!("docker {} -> {}", short(args), out.stderr.trim().chars().take(600).collect::<String>()));
    }
    Ok(out)
}

fn short(args: &[&str]) -> String {
    args.join(" ").chars().take(300).collect()
}

const T: Duration = Duration::from_secs(180);

/// docker ARGS; error if the exit code is not 0.
pub fn docker(args: &[&str]) -> Res<Out> {
    docker_full(args, None, true, T)
}

/// docker ARGS; any exit code.
pub fn docker_nc(args: &[&str]) -> Res<Out> {
    docker_full(args, None, false, T)
}

/// docker ARGS with stdin; error if the exit code is not 0.
pub fn docker_in(args: &[&str], input: &[u8]) -> Res<Out> {
    docker_full(args, Some(input), true, T)
}

// ------------------------------------------------------------------ tar (for docker cp -)
fn octal(field: &mut [u8], v: u64) {
    let s = format!("{:0w$o}", v, w = field.len() - 1);
    field[..s.len()].copy_from_slice(s.as_bytes());
    field[s.len()] = 0;
}

/// A ustar archive of regular files (name, content, mode).
pub fn tar(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mtime = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    for (name, data, mode) in files {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        octal(&mut h[100..108], *mode as u64);
        octal(&mut h[108..116], 0);
        octal(&mut h[116..124], 0);
        octal(&mut h[124..136], data.len() as u64);
        octal(&mut h[136..148], mtime);
        h[148..156].copy_from_slice(b"        ");
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let sum: u32 = h.iter().map(|&b| b as u32).sum();
        let s = format!("{:06o}\0 ", sum);
        h[148..156].copy_from_slice(s.as_bytes());
        out.extend_from_slice(&h);
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

/// Copy files into a container directory (tar through stdin: no host path quirks).
pub fn put_files(container: &str, dest: &str, files: &[(&str, &[u8], u32)]) -> Res<()> {
    docker_in(&["cp", "-", &format!("{container}:{dest}")], &tar(files)).map(|_| ())
}

// ------------------------------------------------------------------ parallel map
/// Apply f to every item with up to `workers` threads; results in item order.
pub fn pmap<T: Sync, R: Send>(items: &[T], workers: usize, f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let n = items.len();
    let next = AtomicUsize::new(0);
    let out: Vec<Mutex<Option<R>>> = (0..n).map(|_| Mutex::new(None)).collect();
    std::thread::scope(|s| {
        for _ in 0..workers.min(n).max(1) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                if i >= n {
                    break;
                }
                let r = f(&items[i]);
                *out[i].lock().unwrap() = Some(r);
            });
        }
    });
    out.into_iter().map(|m| m.into_inner().unwrap().unwrap()).collect()
}

/// pmap for fallible work: the first error (in item order) wins.
pub fn try_pmap<T: Sync, R: Send>(items: &[T], workers: usize, f: impl Fn(&T) -> Res<R> + Sync) -> Res<Vec<R>> {
    pmap(items, workers, f).into_iter().collect()
}

// ------------------------------------------------------------------ IPv4
pub fn parse_ip(s: &str) -> Res<u32> {
    let p: Vec<&str> = s.split('.').collect();
    if p.len() != 4 {
        return Err(format!("bad IPv4 address {s:?}"));
    }
    let mut v = 0u32;
    for x in p {
        v = (v << 8) | x.parse::<u8>().map_err(|_| format!("bad IPv4 address {s:?}"))? as u32;
    }
    Ok(v)
}

pub fn ipstr(v: u32) -> String {
    format!("{}.{}.{}.{}", v >> 24, (v >> 16) & 255, (v >> 8) & 255, v & 255)
}

pub fn mask(len: u8) -> u32 {
    if len == 0 { 0 } else { u32::MAX << (32 - len as u32) }
}

/// "a.b.c.d/len" with no host bits set (like Python's ip_network(strict=True)).
pub fn parse_net(s: &str) -> Res<(u32, u8)> {
    let (a, l) = s.split_once('/').ok_or_else(|| format!("bad prefix {s:?}"))?;
    let len: u8 = l.parse().map_err(|_| format!("bad prefix {s:?}"))?;
    if len > 32 {
        return Err(format!("bad prefix {s:?}"));
    }
    let v = parse_ip(a)?;
    if v & !mask(len) != 0 {
        return Err(format!("prefix {s} has host bits set"));
    }
    Ok((v, len))
}

pub fn netstr(v: u32, len: u8) -> String {
    format!("{}/{len}", ipstr(v))
}

pub fn in_net(ip: u32, net: u32, len: u8) -> bool {
    ip & mask(len) == net
}

// ------------------------------------------------------------------ names and CSV
/// Characters Docker accepts in names; everything else becomes '_'.
pub fn safe(x: &str) -> String {
    x.chars().map(|c| if c.is_ascii_alphanumeric() || "_.-".contains(c) { c } else { '_' }).collect()
}

pub fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}
