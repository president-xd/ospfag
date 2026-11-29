//! Docker driver for the NetworKit side: one long-lived container per run; per network the input
//! JSON is copied in, `nk_adapter.py` runs inside the container, and the result JSON and the
//! distance file are copied back out.

use std::path::Path;
use std::process::{Command, Stdio};

pub const IMAGE: &str = "ospfag-networkit:1";

fn docker(args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new("docker")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("docker: {e}"))?;
    if !out.status.success() {
        return Err(format!("docker {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(out.stdout)
}

fn text(b: Vec<u8>) -> String {
    String::from_utf8_lossy(&b).trim().to_string()
}

pub struct Nk {
    name: String,
    pub image_id: String,
}

impl Nk {
    /// Build the image (cached by Docker, so this is quick when nothing changed; it keeps the image
    /// in step with the adapter script) and start the container.
    pub fn start(root: &Path) -> Result<Nk, String> {
        let ctx = root.join("baselines").join("networkit");
        docker(&["build", "-q", "-t", IMAGE, &ctx.to_string_lossy()])?;
        let image_id = text(docker(&["image", "inspect", "--format", "{{.Id}}", IMAGE])?);
        let name = format!("bl-networkit-{}", std::process::id());
        let _ = docker(&["rm", "-f", &name]);
        docker(&["run", "-d", "--rm", "--name", &name, "-e", "OMP_NUM_THREADS=1", IMAGE, "sleep", "infinity"])?;
        docker(&["exec", &name, "mkdir", "-p", "/work"])?;
        Ok(Nk { name, image_id })
    }

    /// Run the adapter on `input` (host path). Writes the adapter's result JSON to `output` (host
    /// path) and returns the bytes of its distance file.
    pub fn run(&self, input: &Path, output: &Path) -> Result<Vec<u8>, String> {
        let c = &self.name;
        docker(&["exec", c, "rm", "-f", "/work/in.json", "/work/out.json", "/work/dist.bin"])?;
        docker(&["cp", &input.to_string_lossy(), &format!("{c}:/work/in.json")])?;
        docker(&[
            "exec",
            c,
            "python",
            "/opt/bl-networkit/nk_adapter.py",
            "/work/in.json",
            "/work/out.json",
            "/work/dist.bin",
        ])?;
        docker(&["cp", &format!("{c}:/work/out.json"), &output.to_string_lossy()])?;
        let dist = docker(&["exec", c, "cat", "/work/dist.bin"])?;
        docker(&["exec", c, "rm", "-f", "/work/dist.bin"])?;
        Ok(dist)
    }
}

impl Drop for Nk {
    fn drop(&mut self) {
        let _ = docker(&["rm", "-f", &self.name]);
    }
}
