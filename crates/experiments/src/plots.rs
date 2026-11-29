//! Every figure, made from the raw CSV files in results/ (never from hand-edited numbers).
//! Output: results/figures/*.svg.

use crate::svg::{boxplot, legend, lin_domain, log_domain, panel, Axis, Svg, Swatch, GRAY, INK, INK2, SERIES};
use crate::util::{median, read_csv, results, Row};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn fig(name: &str) -> PathBuf {
    results().join("figures").join(name)
}

fn x(v: f64) -> String {
    if v >= 100.0 { format!("{v:.0}x") } else { format!("{v:.1}x") }
}

/// Median router count per size, for axis labels.
fn routers_by_size(inst: &[Row]) -> BTreeMap<i64, f64> {
    let mut m: BTreeMap<i64, Vec<f64>> = BTreeMap::new();
    for i in inst {
        m.entry(i.i("size")).or_default().push(i.f("routers"));
    }
    m.into_iter().map(|(k, v)| (k, median(v))).collect()
}

pub fn scaling() -> Result<(), String> {
    let dir = results().join("scaling");
    let (Some(rows), Some(inst)) = (read_csv(&dir.join("events.csv")), read_csv(&dir.join("instances.csv"))) else {
        return Ok(());
    };
    let routers = routers_by_size(&inst);
    let sizes: Vec<i64> = routers.keys().copied().collect();
    let color = |s: i64| SERIES[sizes.iter().position(|x| *x == s).unwrap() % SERIES.len()];
    let shown: Vec<i64> = if sizes.len() > 5 { sizes.iter().copied().skip(sizes.len() - 5).collect() } else { sizes.clone() };
    let shown_color = |s: i64| SERIES[shown.iter().position(|x| *x == s).unwrap()];

    // 1. work against change size, both layers (two charts, each with one y-axis)
    let mut s = Svg::new(1000.0, 430.0);
    let pts1: Vec<(i64, f64, f64)> = rows
        .iter()
        .filter(|r| shown.contains(&r.i("size")))
        .map(|r| (r.i("size"), r.f("delta").max(1.0), (r.f("sum_rhs") + r.f("sum_pops")).max(1.0)))
        .collect();
    let pts2: Vec<(i64, f64, f64)> = rows
        .iter()
        .filter(|r| shown.contains(&r.i("size")))
        .map(|r| (r.i("size"), r.f("changed_nh").max(1.0), r.f("groups_rewalked").max(1.0)))
        .collect();
    for (k, (pts, title, xl, yl)) in [
        (&pts1, "Attack-graph layer", "change size |δ| (facts changed + their rules)", "solver work (heap pops + rule evaluations)"),
        (&pts2, "Routing-to-reach layer", "changed next hops (router, destination)", "traffic groups re-checked"),
    ]
    .into_iter()
    .enumerate()
    {
        let p = panel(&mut s, k as f64 * 500.0, 0.0, 500.0, 400.0, title,
                      Axis::num(log_domain(pts.iter().map(|p| p.1)), true, xl), Axis::num(log_domain(pts.iter().map(|p| p.2)), true, yl));
        for (sz, a, b) in pts.iter() {
            s.circle(p.xs.map(*a), p.ys.map(*b), 2.6, shown_color(*sz), 0.55, &format!("{} routers: {a}, {b}", routers[sz]));
        }
    }
    let items: Vec<(&str, String)> = shown.iter().map(|sz| (shown_color(*sz), format!("{:.0} routers", routers[sz]))).collect();
    legend(&mut s, 70.0, 422.0, &items, Swatch::Dot);
    s.save(&fig("work_vs_change.svg"))?;

    // 2. speed-up over full recomputation, per size and event kind
    let chk: Vec<&Row> = rows.iter().filter(|r| r.has("full_s")).collect();
    let mut s = Svg::new(1400.0, 380.0);
    let all: Vec<f64> = chk.iter().map(|r| r.f("full_s") / r.f("whatif_s")).collect();
    let dom = log_domain(all.iter().copied().chain([1.0]));
    for (k, (kind, title)) in [("fail", "Single link failure"), ("lie", "Own-link routing lie (staged)"), ("prefix", "Prefix lie, then retreat (C4)"),
                               ("config", "Configuration change")]
        .into_iter()
        .enumerate()
    {
        let cats: Vec<String> = sizes.iter().map(|sz| format!("{:.0}", routers[sz])).collect();
        let p = panel(&mut s, k as f64 * 350.0, 0.0, 350.0, 380.0, title, Axis::cats(cats, "routers in the network (median)"),
                      Axis::num(dom, true, if k == 0 { "speed-up (full rebuild / what-if)" } else { "" }));
        s.line(p.left, p.ys.map(1.0), p.right, p.ys.map(1.0), GRAY, 1.0, "4 3");
        for (i, sz) in sizes.iter().enumerate() {
            let d: Vec<f64> = chk.iter().filter(|r| r.get("kind") == kind && r.i("size") == *sz).map(|r| r.f("full_s") / r.f("whatif_s")).collect();
            boxplot(&mut s, &p, i as f64 + 1.0, &d, color(*sz), &x);
        }
    }
    s.save(&fig("speedup.svg"))?;

    // 3. time against network size: full build vs one what-if (median, per kind)
    let mut s = Svg::new(640.0, 440.0);
    let xs: Vec<f64> = sizes.iter().map(|sz| routers[sz]).collect();
    let full: Vec<f64> = sizes.iter().map(|sz| median(inst.iter().filter(|i| i.i("size") == *sz).map(|i| i.f("build_s")).collect())).collect();
    let kinds = [("fail", "what-if: link failure"), ("lie", "what-if: own-link lie"), ("prefix", "what-if: prefix lie + retreat"),
                 ("config", "what-if: configuration change")];
    let wif: Vec<Vec<f64>> = kinds
        .iter()
        .map(|(k, _)| sizes.iter().map(|sz| median(rows.iter().filter(|r| r.i("size") == *sz && r.get("kind") == *k).map(|r| r.f("whatif_s")).collect())).collect())
        .collect();
    let dom_y = log_domain(full.iter().chain(wif.iter().flatten()).copied());
    let p = panel(&mut s, 0.0, 0.0, 640.0, 390.0, "Time per scenario", Axis::num(log_domain(xs.iter().copied()), true, "routers (log scale)"),
                  Axis::num(dom_y, true, "seconds (median, log scale)"));
    let mut items = Vec::new();
    for (j, (series, name)) in std::iter::once((&full, "full build (BL1)")).chain(wif.iter().zip(kinds.iter().map(|k| k.1))).enumerate() {
        let pts: Vec<(f64, f64)> = xs.iter().zip(series.iter()).filter(|(_, y)| y.is_finite()).map(|(a, b)| (p.xs.map(*a), p.ys.map(*b))).collect();
        s.polyline(&pts, SERIES[j], 2.0);
        for (a, b) in xs.iter().zip(series.iter()) {
            if b.is_finite() {
                s.circle(p.xs.map(*a), p.ys.map(*b), 4.0, SERIES[j], 1.0, &format!("{name}: {a:.0} routers, {b:.4} s"));
            }
        }
        items.push((SERIES[j], name.to_string()));
    }
    legend(&mut s, 70.0, 412.0, &items, Swatch::Line);
    s.save(&fig("time_vs_size.svg"))?;

    // 4. how much of the network a single event touches
    let mut s = Svg::new(640.0, 380.0);
    let cats: Vec<String> = sizes.iter().map(|sz| format!("{:.0}", routers[sz])).collect();
    let p = panel(&mut s, 0.0, 0.0, 640.0, 380.0, "Share of traffic groups re-checked per event", Axis::cats(cats, "routers"),
                  Axis::num((0.0, 1.0), false, "fraction of all groups"));
    for (i, sz) in sizes.iter().enumerate() {
        let d: Vec<f64> = rows.iter().filter(|r| r.i("size") == *sz).map(|r| r.f("groups_rewalked") / r.f("groups_total").max(1.0)).collect();
        boxplot(&mut s, &p, i as f64 + 1.0, &d, color(*sz), &|v| format!("{:.0}%", v * 100.0));
    }
    s.save(&fig("rewalk_fraction.svg"))
}

pub fn ladder() -> Result<(), String> {
    let Some(rows) = read_csv(&results().join("ladder").join("goals.csv")) else { return Ok(()) };
    let cats = ["C0", "C1", "C2", "C3", "C4", "none"];
    let colors = [SERIES[0], SERIES[1], SERIES[2], SERIES[3], SERIES[4], GRAY];
    let names = ["C0 hosts only", "C1 + routers", "C2 + local re-route", "C3 + own-link lie", "C4 + prefix lie / retreat", "not reachable"];
    let mut keys: Vec<(i64, String, String)> = rows.iter().map(|r| (r.i("size"), r.get("mode").to_string(), r.get("vuln_frac").to_string())).collect();
    keys.sort();
    keys.dedup();
    let rowh = 26.0;
    let (left, right, top) = (190.0, 860.0, 34.0);
    let h = top + rowh * keys.len() as f64 + 70.0;
    let mut s = Svg::new(880.0, h);
    s.text(8.0, 18.0, "Lowest capability level that reaches each goal", 13.0, INK, "start", true);
    for (i, (sz, m, v)) in keys.iter().enumerate() {
        let sub: Vec<&Row> = rows.iter().filter(|r| r.i("size") == *sz && r.get("mode") == m && r.get("vuln_frac") == v).collect();
        let y = top + i as f64 * rowh;
        s.text(left - 8.0, y + 15.0, &format!("{sz} access, {m}, vuln {v}"), 10.0, INK2, "end", false);
        let mut x0 = left;
        for (c, col) in cats.iter().zip(colors) {
            let n = sub.iter().filter(|r| r.get("first_level") == *c).count();
            let w = (right - left) * n as f64 / sub.len() as f64;
            if n > 0 {
                s.rect(x0, y + 3.0, (w - 2.0).max(0.5), rowh - 6.0, col, 1.0, 2.0, &format!("{c}: {n} of {} goals", sub.len()));
                if w > 26.0 {
                    s.text(x0 + w / 2.0 - 1.0, y + 17.0, &n.to_string(), 9.0, INK, "middle", false);
                }
            }
            x0 += w;
        }
    }
    let yb = top + rowh * keys.len() as f64 + 16.0;
    s.text((left + right) / 2.0, yb, "share of goals (bar width), count written inside", 10.0, INK2, "middle", false);
    let items: Vec<(&str, String)> = colors.iter().zip(names).map(|(c, n)| (*c, n.to_string())).collect();
    legend(&mut s, 20.0, yb + 30.0, &items, Swatch::Block);
    s.save(&fig("first_level.svg"))?;

    // double counting: pay-once probability over plain-sum probability of the same best attack
    let ratios: Vec<f64> = rows.iter().filter(|r| r.has("C3_ub")).map(|r| (r.f("C3_tree") - r.f("C3_ub")).exp()).collect();
    if ratios.is_empty() {
        return Ok(());
    }
    let mut s = Svg::new(640.0, 380.0);
    // log-spaced bins on a log axis: most goals sit at or near 1, a few far out
    let (lo, hi) = (1.0f64, log_domain(ratios.iter().copied().chain([10.0])).1);
    let bins = 30;
    let edge = |i: usize| lo * (hi / lo).powf(i as f64 / bins as f64);
    let mut cnt = vec![0usize; bins];
    for r in &ratios {
        let k = ((r / lo).ln() / (hi / lo).ln() * bins as f64).floor().max(0.0) as usize;
        cnt[k.min(bins - 1)] += 1;
    }
    let exact = ratios.iter().filter(|r| **r < 1.0 + 1e-9).count();
    let title = format!("How far the plain sum under-states attack probability (C3; {exact} of {} goals have no error)", ratios.len());
    let p = panel(&mut s, 0.0, 0.0, 640.0, 380.0, &title,
                  Axis::num((lo, hi), true, "pay-once probability / plain-sum probability (log scale; 1 = no error)"),
                  Axis::num(lin_domain(cnt.iter().map(|c| *c as f64), true), false, "goals"));
    for (i, c) in cnt.iter().enumerate() {
        if *c > 0 {
            let (x0, x1) = (p.xs.map(edge(i)), p.xs.map(edge(i + 1)));
            let y = p.ys.map(*c as f64);
            s.rect(x0 + 1.0, y, x1 - x0 - 2.0, p.bottom - y, SERIES[0], 1.0, 2.0,
                   &format!("{:.2} to {:.2}: {c} goals", edge(i), edge(i + 1)));
        }
    }
    s.save(&fig("double_counting.svg"))
}

/// Historic Part K benchmark (Rust against the retired Python reference, same events).
pub fn rust_vs_python() -> Result<(), String> {
    let dir = results().join("rust");
    let (Some(rows), Some(inst)) = (read_csv(&dir.join("events.csv")), read_csv(&dir.join("instances.csv"))) else {
        return Ok(());
    };
    let routers = routers_by_size(&inst);
    let mut s = Svg::new(640.0, 420.0);
    let series: Vec<(&str, &str, Vec<(f64, f64)>)> = [("python", "Python reference"), ("rust", "Rust version")]
        .iter()
        .map(|(imp, name)| {
            let pts = routers
                .iter()
                .filter_map(|(sz, r)| {
                    let v: Vec<f64> = rows.iter().filter(|x| x.i("size") == *sz && x.get("impl") == *imp).map(|x| x.f("whatif_s") * 1000.0).collect();
                    (!v.is_empty()).then(|| (*r, median(v)))
                })
                .collect();
            (*imp, *name, pts)
        })
        .collect();
    let p = panel(&mut s, 0.0, 0.0, 640.0, 390.0, "Time per what-if scenario (same events)",
                  Axis::num(log_domain(routers.values().copied()), true, "routers (log scale)"),
                  Axis::num(log_domain(series.iter().flat_map(|x| x.2.iter().map(|p| p.1))), true, "milliseconds (median, log scale)"));
    let mut items = Vec::new();
    for (j, (_, name, pts)) in series.iter().enumerate() {
        let px: Vec<(f64, f64)> = pts.iter().map(|(a, b)| (p.xs.map(*a), p.ys.map(*b))).collect();
        s.polyline(&px, SERIES[j], 2.0);
        for ((a, b), q) in pts.iter().zip(&px) {
            s.circle(q.0, q.1, 4.0, SERIES[j], 1.0, &format!("{name}: {a:.0} routers, {b:.2} ms"));
        }
        items.push((SERIES[j], name.to_string()));
    }
    legend(&mut s, 70.0, 412.0, &items, Swatch::Line);
    s.save(&fig("rust_vs_python.svg"))
}

pub fn criticality() -> Result<(), String> {
    let Some(rows) = read_csv(&results().join("criticality").join("correlation.csv")) else { return Ok(()) };
    let pairs = [
        ("spearman_C3_C1", "C3 vs C1"),
        ("spearman_C3_betweenness", "C3 vs betw."),
        ("spearman_C1_betweenness", "C1 vs betw."),
        ("spearman_C4_C3", "C4 vs C3"),
        ("spearman_C4_betweenness", "C4 vs betw."),
    ];
    let mut s = Svg::new(700.0, 380.0);
    let p = panel(&mut s, 0.0, 0.0, 700.0, 380.0, "Router danger ranking against other rankings",
                  Axis::cats(pairs.iter().map(|p| p.1.to_string()).collect(), "rank correlation pair (one value per network)"),
                  Axis::num((-1.0, 1.0), false, "Spearman rank correlation"));
    s.line(p.left, p.ys.map(0.0), p.right, p.ys.map(0.0), GRAY, 1.0, "4 3");
    for (i, (k, _)) in pairs.iter().enumerate() {
        let d: Vec<f64> = rows.iter().map(|r| r.f(k)).filter(|v| !v.is_nan()).collect();
        boxplot(&mut s, &p, i as f64 + 1.0, &d, SERIES[i], &|v| format!("{v:.2}"));
    }
    s.save(&fig("criticality.svg"))
}

pub fn all() -> Result<(), String> {
    scaling()?;
    ladder()?;
    rust_vs_python()?;
    criticality()
}
