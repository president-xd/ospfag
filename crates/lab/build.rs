//! Builds the probe agent (crates/lab/agent) as a static x86_64-unknown-linux-musl binary with
//! rust-lld, so that `cargo build -p ospfag-lab` alone produces a driver that carries its agent.
//! Needs the target's standard library: `rustup target add x86_64-unknown-linux-musl`.

use std::env;
use std::path::PathBuf;
use std::process::Command;

const TARGET: &str = "x86_64-unknown-linux-musl";

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let agent = manifest.join("agent");
    println!("cargo:rerun-if-changed=agent/src");
    println!("cargo:rerun-if-changed=agent/Cargo.toml");
    let tdir = PathBuf::from(env::var("OUT_DIR").unwrap()).join("agent-target");
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let status = Command::new(cargo)
        .args(["build", "--release", "--offline", "--target", TARGET, "--manifest-path"])
        .arg(agent.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&tdir)
        .env("CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER", "rust-lld")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_BUILD_RUSTFLAGS")
        .env_remove("CARGO_BUILD_TARGET")
        .status()
        .expect("cannot run cargo to build the lab agent");
    if !status.success() {
        panic!("building the lab agent for {TARGET} failed (is the target installed? `rustup target add {TARGET}`)");
    }
    let bin = tdir.join(TARGET).join("release").join("ospfag-lab-agent");
    println!("cargo:rustc-env=OSPFAG_LAB_AGENT={}", bin.display());
}
