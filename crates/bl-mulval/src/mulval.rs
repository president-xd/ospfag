//! Running MulVAL inside the ospfag-mulval container and reading its attack graph.
//!
//! One long-lived container (`ospfag-mulval-run`) is started per command, so container start-up is
//! never timed. Each run pipes the input file into /opt/ospfag/run_mulval.sh, which times
//! graph_gen.sh inside the container; the run directory is then copied out with `docker cp`.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

pub const IMAGE: &str = "ospfag-mulval:1";
pub const CONTAINER: &str = "ospfag-mulval-run";

fn docker(args: &[&str]) -> Result<String, String> {
    let out = Command::new("docker").args(args).output().map_err(|e| format!("docker: {e}"))?;
    if !out.status.success() {
        return Err(format!("docker {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[derive(Debug, Default, Clone)]
pub struct RunOut {
    pub rc: i32,
    pub total_s: f64,
    pub xsb_s: f64,
    pub java_s: f64,
    /// the same run timed on the host with a monotonic clock (Instant), docker exec included
    pub host_s: f64,
    /// hosts H with an execCode(H, _) vertex in the attack graph
    pub exec: BTreeSet<String>,
    pub vertices: usize,
    pub and_n: usize,
    pub or_n: usize,
    pub leaf_n: usize,
    pub arcs: usize,
    /// graph_gen.sh reported "No attack paths found." (no goal derivable)
    pub no_paths: bool,
}

pub struct Container;

impl Container {
    pub fn start() -> Result<Container, String> {
        let _ = Command::new("docker").args(["rm", "-f", CONTAINER]).output();
        docker(&["run", "-d", "--rm", "--name", CONTAINER, IMAGE, "sleep", "infinity"])
            .map_err(|e| format!("{e}\n(build the image first: docker build -t {IMAGE} baselines/mulval)"))?;
        Ok(Container)
    }

    pub fn versions(&self) -> String {
        docker(&["exec", CONTAINER, "cat", "/opt/ospfag/VERSIONS"]).unwrap_or_default()
    }

    /// The fixed cost of one `docker exec -i` with a small input piped in, as `run` pays it: the
    /// median of 9 runs of a command that does nothing, timed on the host with a monotonic clock.
    pub fn exec_overhead(&self) -> Result<f64, String> {
        let mut v = Vec::new();
        for _ in 0..9 {
            let t = std::time::Instant::now();
            let mut child = Command::new("docker")
                .args(["exec", "-i", CONTAINER, "sh", "-c", "cat > /dev/null; echo rc=0"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("docker exec: {e}"))?;
            child.stdin.take().unwrap().write_all(b"attackerLocated(internet).\n").map_err(|e| e.to_string())?;
            let out = child.wait_with_output().map_err(|e| format!("docker exec: {e}"))?;
            if !out.status.success() {
                return Err(format!("empty docker exec failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
            }
            v.push(t.elapsed().as_secs_f64());
        }
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        Ok(v[v.len() / 2])
    }

    /// Run MulVAL on `input`. With `out_dir`, the run directory is copied there and the attack
    /// graph is read; without it only the times are returned (repeat runs for timing).
    pub fn run(&self, name: &str, input: &str, out_dir: Option<&Path>) -> Result<RunOut, String> {
        let t_host = std::time::Instant::now();
        let mut child = Command::new("docker")
            .args(["exec", "-i", CONTAINER, "/opt/ospfag/run_mulval.sh", name])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("docker exec: {e}"))?;
        let mut stdin = child.stdin.take().unwrap();
        let data = input.as_bytes().to_vec();
        let writer = std::thread::spawn(move || stdin.write_all(&data));
        let out = child.wait_with_output().map_err(|e| format!("docker exec: {e}"))?;
        writer.join().map_err(|_| "stdin writer panicked")?.map_err(|e| format!("writing input: {e}"))?;
        let host_s = t_host.elapsed().as_secs_f64();
        if !out.status.success() {
            return Err(format!("run_mulval.sh failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        let mut r = RunOut { host_s, ..RunOut::default() };
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            let n: i64 = v.trim().parse().unwrap_or(-1);
            match k {
                "rc" => r.rc = n as i32,
                "total_us" => r.total_s = n as f64 / 1e6,
                "xsb_us" => r.xsb_s = n as f64 / 1e6,
                "java_us" => r.java_s = n as f64 / 1e6,
                _ => {}
            }
        }
        let Some(out_dir) = out_dir else {
            docker(&["exec", CONTAINER, "rm", "-rf", &format!("/tmp/runs/{name}")])?;
            return Ok(r);
        };
        if out_dir.exists() {
            std::fs::remove_dir_all(out_dir).map_err(|e| format!("{}: {e}", out_dir.display()))?;
        }
        std::fs::create_dir_all(out_dir).map_err(|e| format!("{}: {e}", out_dir.display()))?;
        let src = format!("{CONTAINER}:/tmp/runs/{name}/.");
        let dst = out_dir.to_string_lossy().replace('\\', "/");
        docker(&["cp", &src, &dst])?;
        docker(&["exec", CONTAINER, "rm", "-rf", &format!("/tmp/runs/{name}")])?;
        let read = |f: &str| std::fs::read_to_string(out_dir.join(f)).unwrap_or_default();
        // graph_gen.sh exits 1 when no goal is derivable ("No attack paths found."); any other
        // failure is an error, never an empty goal set.
        let log = read("graph_gen.log");
        r.no_paths = log.contains("No attack paths found");
        if r.rc != 0 && !r.no_paths {
            return Err(format!("MulVAL failed on {name} (exit {}), see {}:\n{}", r.rc, out_dir.display(), log.trim()));
        }
        for line in read("VERTICES.CSV").lines() {
            let Some((fact, kind)) = parse_vertex(line) else { continue };
            r.vertices += 1;
            match kind {
                "AND" => r.and_n += 1,
                "OR" => r.or_n += 1,
                "LEAF" => r.leaf_n += 1,
                _ => {}
            }
            if let Some(h) = exec_host(fact) {
                r.exec.insert(h);
            }
        }
        r.arcs = read("ARCS.CSV").lines().filter(|l| !l.trim().is_empty()).count();
        prune(out_dir);
        Ok(r)
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-f", CONTAINER]).output();
    }
}

/// Keep the run directories small: AttackGraph.txt repeats VERTICES.CSV + ARCS.CSV, and
/// AttackGraph.xml and trace_output.P are large and derived. For big runs (input over 2 MB) only the
/// logs are kept; `bl-mulval export` / `compare` regenerate the rest.
fn prune(dir: &Path) {
    for f in ["AttackGraph.txt", "AttackGraph.xml", "trace_output.P"] {
        let _ = std::fs::remove_file(dir.join(f));
    }
    if std::fs::metadata(dir.join("input.P")).map(|m| m.len()).unwrap_or(0) > 2_000_000 {
        for f in ["input.P", "VERTICES.CSV", "ARCS.CSV"] {
            let _ = std::fs::remove_file(dir.join(f));
        }
        let note = "input.P, VERTICES.CSV and ARCS.CSV removed (input over 2 MB); counts are in compare.csv\n";
        let _ = std::fs::write(dir.join("PRUNED.txt"), note);
    }
}

/// `12,"execCode('D',root)","OR",0` -> ("execCode('D',root)", "OR")
fn parse_vertex(line: &str) -> Option<(&str, &str)> {
    let a = line.find(",\"")? + 2;
    let rest = &line[a..];
    let b = rest.rfind("\",\"")?;
    let fact = &rest[..b];
    let kind = rest[b + 3..].split('"').next()?;
    Some((fact, kind))
}

/// `execCode('D',root)` -> "D"
fn exec_host(fact: &str) -> Option<String> {
    let inner = fact.strip_prefix("execCode(")?.strip_suffix(')')?;
    let (host, _perm) = inner.rsplit_once(',')?;
    Some(unquote(host))
}

pub fn unquote(a: &str) -> String {
    match a.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')) {
        Some(x) => x.replace("\\'", "'").replace("''", "'").replace("\\\\", "\\"),
        None => a.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vertices() {
        let (f, k) = parse_vertex("12,\"execCode('D',root)\",\"OR\",0").unwrap();
        assert_eq!((f, k), ("execCode('D',root)", "OR"));
        assert_eq!(exec_host(f).as_deref(), Some("D"));
        let (f, k) = parse_vertex("1,\"execCode(workStation,root)\",\"OR\",0").unwrap();
        assert_eq!(k, "OR");
        assert_eq!(exec_host(f).as_deref(), Some("workStation"));
        let (f, k) = parse_vertex("3,\"hacl('X','W',tcp,80)\",\"LEAF\",1").unwrap();
        assert_eq!((f, k), ("hacl('X','W',tcp,80)", "LEAF"));
        assert_eq!(exec_host(f), None);
        assert_eq!(unquote("'it\\'s'"), "it's");
    }
}
