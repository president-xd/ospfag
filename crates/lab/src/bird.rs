//! BIRD 2 support: the second, independent OSPF implementation of the lab.
//! The configuration mirrors what the FRR path configures: OSPFv2, each interface in its area,
//! point-to-point links with the router's own outgoing cost and FRR's default timers (hello 10,
//! dead 40), passive (stub) subnet interfaces, ECMP into the kernel (merge paths), and the
//! prefix-lie and management dummy interfaces as stubs.

use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

pub const BIRD_IMAGE: &str = "ospfag-bird:1";
pub const BIRD_CTL: &str = "/run/bird/bird.ctl";

/// One OSPF interface of a BIRD router: (name, cost or None for a stub interface, area).
pub struct BirdIf {
    pub name: String,
    pub cost: Option<i64>,
    pub area: u32,
}

/// The base configuration a container starts with (no OSPF until the interfaces are known).
pub fn base_conf(rid: &str) -> String {
    format!("router id {rid};\nlog stderr all;\nprotocol device {{ scan time 1; }}\n")
}

pub fn conf(rid: &str, ifs: &[BirdIf]) -> String {
    let mut s = base_conf(rid);
    s.push_str(
        "protocol kernel {\n  ipv4 { import none; export all; };\n  merge paths yes limit 16;\n  scan time 2;\n}\n\
         protocol ospf v2 ospf1 {\n  ecmp yes limit 16;\n",
    );
    // every area with an interface (BIRD counts configured areas to decide whether it is an area
    // border router, so an empty backbone block would make every router one)
    let mut areas: Vec<u32> = ifs.iter().map(|f| f.area).collect();
    if areas.is_empty() {
        areas.push(0);
    }
    areas.sort_unstable();
    areas.dedup();
    for a in areas {
        s.push_str(&format!("  area {a} {{\n"));
        for f in ifs.iter().filter(|f| f.area == a) {
            match f.cost {
                Some(c) => s.push_str(&format!("    interface \"{}\" {{ type ptp; cost {c}; hello 10; dead 40; }};\n", f.name)),
                None => s.push_str(&format!("    interface \"{}\" {{ stub yes; }};\n", f.name)),
            }
        }
        s.push_str("  };\n");
    }
    s.push_str("}\n");
    s
}

/// Router ids of neighbours in state Full, and of those in any other state, from
/// `birdc show ospf neighbors`.
pub fn neighbors(text: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let (mut full, mut other) = (BTreeSet::new(), BTreeSet::new());
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        // Router ID, Pri, State, DTime, Interface, Router IP
        if f.len() >= 6 && f[0].split('.').count() == 4 && f[0].split('.').all(|x| x.parse::<u8>().is_ok()) {
            if f[2].starts_with("Full") {
                full.insert(f[0].to_string());
            } else {
                other.insert(f[0].to_string());
            }
        }
    }
    (full, other)
}

/// OSPF interfaces and their costs from `birdc show ospf interface`, in the shape the FRR path
/// reads (`{ifname: {"cost": N}}`).
pub fn interfaces(text: &str) -> Value {
    let mut out = Map::new();
    let mut cur: Option<String> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Interface ") {
            let name = rest.split_whitespace().next().unwrap_or("").to_string();
            out.insert(name.clone(), json!({}));
            cur = Some(name);
        } else if let (Some(c), Some(v)) = (&cur, t.strip_prefix("Cost:")) {
            if let Ok(n) = v.trim().parse::<i64>() {
                out.insert(c.clone(), json!({"cost": n}));
            }
        }
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_neighbors() {
        let t = "BIRD 2.0.12 ready.\nospf1:\nRouter ID   \tPri\t     State     \tDTime\tInterface  Router IP\n\
                 1.0.0.2     \t  1\tFull/PtP     \t34.982\teth1       10.255.0.3\n\
                 1.0.0.3     \t  1\tInit/PtP     \t34.982\teth2       10.255.0.11\n";
        let (f, o) = neighbors(t);
        assert_eq!(f.into_iter().collect::<Vec<_>>(), vec!["1.0.0.2"]);
        assert_eq!(o.into_iter().collect::<Vec<_>>(), vec!["1.0.0.3"]);
    }

    #[test]
    fn parse_interfaces() {
        let t = "BIRD 2.0.12 ready.\nospf1:\nInterface eth1 (10.255.0.2/29)\n\tType: ptp\n\tArea: 0.0.0.0 (0)\n\tState: PtP\n\
                 \tPriority: 1\n\tCost: 25\nInterface eth2 (10.1.1.254/24)\n\tType: stub\n\tCost: 10\n";
        let v = interfaces(t);
        assert_eq!(v["eth1"]["cost"], 25);
        assert_eq!(v["eth2"]["cost"], 10);
    }
}
