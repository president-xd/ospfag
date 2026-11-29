//! Probe agent of the ospfag lab. It runs inside the netshoot containers as a static
//! x86_64-unknown-linux-musl binary (built and embedded by ospfag-lab's build.rs); no dependencies.
//!
//!   ospfag-agent serve NAME [PORT ...]
//!       Listen on every TCP port. Each accepted connection gets "NAME\n", then the server closes it.
//!       With no ports it only waits (sidecars that need no listener).
//!   ospfag-agent connect
//!       Tasks on stdin, one per line: ID DST PORT TRIES TIMEOUT_MS SPORT,SPORT,...
//!       Every (task, source port) runs at the same time. For each source port the agent binds that
//!       port, connects (timeout TIMEOUT_MS), reads one line (same timeout) and closes with an RST
//!       (SO_LINGER 0, so no TIME_WAIT is left). A try succeeds when a non-empty line arrives; it is
//!       repeated with the same source port up to TRIES times. Output, one line per source port:
//!         ID SPORT NAME        the name the answering listener sent
//!         ID SPORT -KIND       no answer in any try; KIND of the last try: timeout, refused,
//!                              hostunreach, netunreach, reset, noanswer (connected, nothing read),
//!                              closed (connected, closed without data), errnoN

use std::io::{BufRead, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::FromRawFd;
use std::sync::Mutex;

#[repr(C)]
struct SockaddrIn {
    family: u16,
    port: u16,
    addr: u32,
    zero: [u8; 8],
}

#[repr(C)]
struct Linger {
    onoff: i32,
    linger: i32,
}

#[repr(C)]
struct Timeval {
    sec: i64,
    usec: i64,
}

// x86_64 Linux constants
const AF_INET: i32 = 2;
const SOCK_STREAM: i32 = 1;
const SOCK_CLOEXEC: i32 = 0o2000000;
const SOL_SOCKET: i32 = 1;
const SO_REUSEADDR: i32 = 2;
const SO_LINGER: i32 = 13;
const SO_RCVTIMEO: i32 = 20;
const SO_SNDTIMEO: i32 = 21;

extern "C" {
    fn socket(domain: i32, ty: i32, proto: i32) -> i32;
    fn setsockopt(fd: i32, level: i32, name: i32, val: *const core::ffi::c_void, len: u32) -> i32;
    fn bind(fd: i32, addr: *const SockaddrIn, len: u32) -> i32;
    fn connect(fd: i32, addr: *const SockaddrIn, len: u32) -> i32;
    fn close(fd: i32) -> i32;
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn kind(e: i32) -> String {
    match e {
        110 | 115 => "timeout".into(), // ETIMEDOUT, EINPROGRESS (connect timed out under SO_SNDTIMEO)
        111 => "refused".into(),
        113 => "hostunreach".into(),
        101 => "netunreach".into(),
        104 => "reset".into(),
        11 => "noanswer".into(), // EAGAIN: read timed out under SO_RCVTIMEO
        _ => format!("errno{e}"),
    }
}

unsafe fn opt<T>(fd: i32, name: i32, v: &T) {
    setsockopt(fd, SOL_SOCKET, name, v as *const T as *const core::ffi::c_void, std::mem::size_of::<T>() as u32);
}

/// One connection attempt from source port `sport`; Ok(name) if the listener answered.
fn one_try(dst: Ipv4Addr, port: u16, sport: u16, timeout_ms: u64) -> Result<String, String> {
    unsafe {
        let fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(kind(errno()));
        }
        let one: i32 = 1;
        opt(fd, SO_REUSEADDR, &one);
        opt(fd, SO_LINGER, &Linger { onoff: 1, linger: 0 });
        let tv = Timeval { sec: (timeout_ms / 1000) as i64, usec: ((timeout_ms % 1000) * 1000) as i64 };
        opt(fd, SO_SNDTIMEO, &tv);
        opt(fd, SO_RCVTIMEO, &tv);
        let local = SockaddrIn { family: AF_INET as u16, port: sport.to_be(), addr: 0, zero: [0; 8] };
        if bind(fd, &local, 16) != 0 {
            let e = errno();
            close(fd);
            return Err(format!("bind-{}", kind(e)));
        }
        let remote = SockaddrIn { family: AF_INET as u16, port: port.to_be(), addr: u32::from(dst).to_be(), zero: [0; 8] };
        if connect(fd, &remote, 16) != 0 {
            let e = errno();
            close(fd);
            return Err(kind(e));
        }
        let mut s = TcpStream::from_raw_fd(fd); // owns the socket now; dropping it sends the RST
        let mut buf = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            match s.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.contains(&b'\n') || buf.len() >= 255 {
                        break;
                    }
                }
                Err(e) => {
                    if buf.is_empty() {
                        return Err(kind(e.raw_os_error().unwrap_or(0)));
                    }
                    break;
                }
            }
        }
        let text = String::from_utf8_lossy(&buf);
        let name: String = text.lines().next().unwrap_or("").trim().split_whitespace().collect::<Vec<_>>().join("_");
        if name.is_empty() {
            Err("closed".into())
        } else {
            Ok(name)
        }
    }
}

fn serve(name: &str, ports: &[u16]) {
    let line = format!("{name}\n");
    let mut handles = Vec::new();
    for &p in ports {
        let l = TcpListener::bind(("0.0.0.0", p)).unwrap_or_else(|e| {
            eprintln!("cannot listen on {p}: {e}");
            std::process::exit(1)
        });
        let line = line.clone();
        handles.push(std::thread::spawn(move || {
            for c in l.incoming() {
                if let Ok(mut c) = c {
                    let _ = c.write_all(line.as_bytes());
                }
            }
        }));
    }
    if handles.is_empty() {
        loop {
            std::thread::park();
        }
    }
    for h in handles {
        let _ = h.join();
    }
}

struct Task {
    id: String,
    dst: Ipv4Addr,
    port: u16,
    tries: u32,
    timeout_ms: u64,
    sports: Vec<u16>,
}

fn parse_task(line: &str) -> Result<Task, String> {
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() != 6 {
        return Err(format!("bad task line: {line:?}"));
    }
    let bad = |what: &str| format!("bad {what} in task line {line:?}");
    Ok(Task {
        id: f[0].to_string(),
        dst: f[1].parse().map_err(|_| bad("address"))?,
        port: f[2].parse().map_err(|_| bad("port"))?,
        tries: f[3].parse().map_err(|_| bad("tries"))?,
        timeout_ms: f[4].parse().map_err(|_| bad("timeout"))?,
        sports: f[5].split(',').map(|x| x.parse().map_err(|_| bad("source port"))).collect::<Result<_, _>>()?,
    })
}

fn run_connect() -> Result<(), String> {
    let mut tasks = Vec::new();
    for line in std::io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        if !line.trim().is_empty() {
            tasks.push(parse_task(&line)?);
        }
    }
    let out = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for t in &tasks {
            for &sp in &t.sports {
                let out = &out;
                std::thread::Builder::new()
                    .stack_size(64 * 1024)
                    .spawn_scoped(s, move || {
                        let mut last = String::from("notried");
                        let mut answer = None;
                        for _ in 0..t.tries {
                            match one_try(t.dst, t.port, sp, t.timeout_ms) {
                                Ok(n) => {
                                    answer = Some(n);
                                    break;
                                }
                                Err(k) => last = k,
                            }
                        }
                        let res = answer.unwrap_or_else(|| format!("-{last}"));
                        out.lock().unwrap().push(format!("{} {} {}", t.id, sp, res));
                    })
                    .expect("spawn");
            }
        }
    });
    let mut so = std::io::stdout().lock();
    for l in out.into_inner().unwrap() {
        writeln!(so, "{l}").map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("serve") if args.len() >= 3 => {
            let ports: Vec<u16> = args[3..].iter().map(|p| p.parse().expect("port")).collect();
            serve(&args[2], &ports);
        }
        Some("connect") => {
            if let Err(e) = run_connect() {
                eprintln!("{e}");
                std::process::exit(2);
            }
        }
        _ => {
            eprintln!("usage: ospfag-agent serve NAME [PORT ...] | connect");
            std::process::exit(2);
        }
    }
}
