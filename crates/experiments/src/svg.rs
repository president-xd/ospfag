//! A small plain-SVG chart writer (no font or system dependencies): linear and log scales, panels
//! with recessive grid and axes, scatter, lines, box plots, bars, legends. Every mark carries an
//! SVG <title>, so hovering in a browser shows its exact value.
//! Palette: the validated default categorical order (blue, orange, aqua, yellow, magenta), light mode.

pub const SERIES: [&str; 5] = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4"];
pub const GRAY: &str = "#9a9a94";
pub const INK: &str = "#1d1d1b";
pub const INK2: &str = "#5f5e58";
const GRID: &str = "#e6e5e0";
const AXIS: &str = "#c9c8c1";
const FONT: &str = "Helvetica, Arial, sans-serif";

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn title_tag(t: &str) -> String {
    if t.is_empty() { String::new() } else { format!("<title>{}</title>", esc(t)) }
}

pub struct Svg {
    pub w: f64,
    pub h: f64,
    body: String,
}

impl Svg {
    pub fn new(w: f64, h: f64) -> Self {
        let mut s = Svg { w, h, body: String::new() };
        s.rect(0.0, 0.0, w, h, "#ffffff", 1.0, 0.0, "");
        s
    }
    pub fn text(&mut self, x: f64, y: f64, s: &str, size: f64, color: &str, anchor: &str, bold: bool) {
        self.body += &format!(
            "<text x=\"{x:.1}\" y=\"{y:.1}\" font-family=\"{FONT}\" font-size=\"{size}\" fill=\"{color}\" text-anchor=\"{anchor}\"{}>{}</text>\n",
            if bold { " font-weight=\"bold\"" } else { "" },
            esc(s)
        );
    }
    pub fn text_up(&mut self, x: f64, y: f64, s: &str, size: f64, color: &str) {
        self.body += &format!(
            "<text x=\"{x:.1}\" y=\"{y:.1}\" font-family=\"{FONT}\" font-size=\"{size}\" fill=\"{color}\" text-anchor=\"middle\" transform=\"rotate(-90 {x:.1} {y:.1})\">{}</text>\n",
            esc(s)
        );
    }
    pub fn line(&mut self, x1: f64, y1: f64, x2: f64, y2: f64, color: &str, width: f64, dash: &str) {
        let d = if dash.is_empty() { String::new() } else { format!(" stroke-dasharray=\"{dash}\"") };
        self.body += &format!(
            "<line x1=\"{x1:.1}\" y1=\"{y1:.1}\" x2=\"{x2:.1}\" y2=\"{y2:.1}\" stroke=\"{color}\" stroke-width=\"{width}\"{d}/>\n"
        );
    }
    #[allow(clippy::too_many_arguments)]
    pub fn rect(&mut self, x: f64, y: f64, w: f64, h: f64, fill: &str, opacity: f64, rx: f64, tip: &str) {
        self.body += &format!(
            "<rect x=\"{x:.1}\" y=\"{y:.1}\" width=\"{:.1}\" height=\"{:.1}\" rx=\"{rx}\" fill=\"{fill}\" fill-opacity=\"{opacity}\">{}</rect>\n",
            w.max(0.0),
            h.max(0.0),
            title_tag(tip)
        );
    }
    pub fn rect_outline(&mut self, x: f64, y: f64, w: f64, h: f64, fill: &str, opacity: f64, stroke: &str, tip: &str) {
        self.body += &format!(
            "<rect x=\"{x:.1}\" y=\"{y:.1}\" width=\"{:.1}\" height=\"{:.1}\" rx=\"2\" fill=\"{fill}\" fill-opacity=\"{opacity}\" stroke=\"{stroke}\" stroke-width=\"1.2\">{}</rect>\n",
            w.max(0.0),
            h.max(0.0),
            title_tag(tip)
        );
    }
    pub fn circle(&mut self, cx: f64, cy: f64, r: f64, fill: &str, opacity: f64, tip: &str) {
        self.body += &format!(
            "<circle cx=\"{cx:.1}\" cy=\"{cy:.1}\" r=\"{r}\" fill=\"{fill}\" fill-opacity=\"{opacity}\" stroke=\"#ffffff\" stroke-width=\"0.6\">{}</circle>\n",
            title_tag(tip)
        );
    }
    pub fn polyline(&mut self, pts: &[(f64, f64)], color: &str, width: f64) {
        let p: Vec<String> = pts.iter().map(|(x, y)| format!("{x:.1},{y:.1}")).collect();
        self.body += &format!(
            "<polyline points=\"{}\" fill=\"none\" stroke=\"{color}\" stroke-width=\"{width}\" stroke-linejoin=\"round\" stroke-linecap=\"round\"/>\n",
            p.join(" ")
        );
    }
    pub fn save(&self, path: &std::path::Path) -> Result<(), String> {
        std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
        let s = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{}\" height=\"{}\" viewBox=\"0 0 {} {}\">\n{}</svg>\n",
            self.w, self.h, self.w, self.h, self.body
        );
        std::fs::write(path, s).map_err(|e| e.to_string())?;
        println!("wrote {}", path.display());
        Ok(())
    }
}

// ------------------------------------------------------------------ scales
#[derive(Clone, Debug)]
pub struct Scale {
    pub lo: f64,
    pub hi: f64,
    pub log: bool,
    pub p0: f64,
    pub p1: f64,
}

pub fn fmt_num(v: f64) -> String {
    if v == 0.0 {
        return "0".into();
    }
    let a = v.abs();
    if a >= 1e5 || a < 1e-3 {
        let e = a.log10().floor() as i32;
        let m = v / 10f64.powi(e);
        if (m - m.round()).abs() < 1e-9 && m.round() == 1.0 { format!("1e{e}") } else { format!("{m:.0}e{e}") }
    } else {
        let s = format!("{v:.3}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

impl Scale {
    pub fn map(&self, v: f64) -> f64 {
        let t = if self.log {
            (v.max(self.lo * 1e-3).log10() - self.lo.log10()) / (self.hi.log10() - self.lo.log10())
        } else {
            (v - self.lo) / (self.hi - self.lo)
        };
        self.p0 + t * (self.p1 - self.p0)
    }
    pub fn ticks(&self) -> Vec<(f64, String)> {
        let mut out = Vec::new();
        if self.log {
            let (a, b) = (self.lo.log10().floor() as i32, self.hi.log10().ceil() as i32);
            let decades = b - a;
            let mults: &[f64] = if decades <= 1 { &[1.0, 2.0, 5.0] } else if decades <= 2 { &[1.0, 3.0] } else { &[1.0] };
            let step = if decades > 7 { 2 } else { 1 };
            for e in (a..=b).step_by(step) {
                for m in mults {
                    let v = m * 10f64.powi(e);
                    if v >= self.lo * 0.999 && v <= self.hi * 1.001 {
                        out.push((v, fmt_num(v)));
                    }
                }
            }
        } else {
            let step = nice_step((self.hi - self.lo) / 5.0);
            let mut v = (self.lo / step).ceil() * step;
            while v <= self.hi + step * 1e-9 {
                out.push((v, fmt_num((v / step).round() * step)));
                v += step;
            }
        }
        out
    }
}

fn nice_step(raw: f64) -> f64 {
    let mag = 10f64.powf(raw.log10().floor());
    let r = raw / mag;
    mag * if r <= 1.0 { 1.0 } else if r <= 2.0 { 2.0 } else if r <= 5.0 { 5.0 } else { 10.0 }
}

/// A log domain covering the data, widened to whole decades.
pub fn log_domain(v: impl Iterator<Item = f64>) -> (f64, f64) {
    let (mut lo, mut hi) = (f64::MAX, f64::MIN);
    for x in v.filter(|x| *x > 0.0 && x.is_finite()) {
        lo = lo.min(x);
        hi = hi.max(x);
    }
    if lo > hi {
        return (1.0, 10.0);
    }
    let (a, b) = (10f64.powf(lo.log10().floor()), 10f64.powf(hi.log10().ceil()));
    if a == b { (a, a * 10.0) } else { (a, b) }
}

/// A linear domain from 0 (or the data minimum) to a nice maximum.
pub fn lin_domain(v: impl Iterator<Item = f64>, from_zero: bool) -> (f64, f64) {
    let (mut lo, mut hi) = (f64::MAX, f64::MIN);
    for x in v.filter(|x| x.is_finite()) {
        lo = lo.min(x);
        hi = hi.max(x);
    }
    if lo > hi {
        return (0.0, 1.0);
    }
    if from_zero {
        lo = lo.min(0.0);
    }
    if hi <= lo {
        hi = lo + 1.0;
    }
    let step = nice_step((hi - lo) / 5.0);
    ((lo / step).floor() * step, (hi / step).ceil() * step)
}

// ------------------------------------------------------------------ panels
pub struct Panel {
    pub xs: Scale,
    pub ys: Scale,
    pub left: f64,
    pub right: f64,
    pub bottom: f64,
}

pub struct Axis<'a> {
    pub lo: f64,
    pub hi: f64,
    pub log: bool,
    pub label: &'a str,
    /// Category labels at positions 1..n instead of numeric ticks.
    pub cats: Option<Vec<String>>,
}

impl<'a> Axis<'a> {
    pub fn num(d: (f64, f64), log: bool, label: &'a str) -> Self {
        Axis { lo: d.0, hi: d.1, log, label, cats: None }
    }
    pub fn cats(c: Vec<String>, label: &'a str) -> Self {
        Axis { lo: 0.5, hi: c.len() as f64 + 0.5, log: false, label, cats: Some(c) }
    }
}

/// Draw a panel at (x, y) of size (w, h) with its title, grid, axes and labels.
pub fn panel(s: &mut Svg, x: f64, y: f64, w: f64, h: f64, title: &str, xa: Axis, ya: Axis) -> Panel {
    let (left, right, top, bottom) = (x + 62.0, x + w - 14.0, y + 30.0, y + h - 44.0);
    let xs = Scale { lo: xa.lo, hi: xa.hi, log: xa.log, p0: left, p1: right };
    let ys = Scale { lo: ya.lo, hi: ya.hi, log: ya.log, p0: bottom, p1: top };
    s.text(x + 8.0, y + 16.0, title, 13.0, INK, "start", true);
    for (v, lab) in ys.ticks() {
        let py = ys.map(v);
        s.line(left, py, right, py, GRID, 0.8, "");
        s.text(left - 6.0, py + 3.5, &lab, 10.0, INK2, "end", false);
    }
    match &xa.cats {
        Some(c) => {
            for (i, lab) in c.iter().enumerate() {
                s.text(xs.map(i as f64 + 1.0), bottom + 15.0, lab, 10.0, INK2, "middle", false);
            }
        }
        None => {
            for (v, lab) in xs.ticks() {
                let px = xs.map(v);
                s.line(px, top, px, bottom, GRID, 0.8, "");
                s.text(px, bottom + 15.0, &lab, 10.0, INK2, "middle", false);
            }
        }
    }
    s.line(left, bottom, right, bottom, AXIS, 1.0, "");
    s.line(left, top, left, bottom, AXIS, 1.0, "");
    s.text((left + right) / 2.0, bottom + 34.0, xa.label, 10.5, INK2, "middle", false);
    s.text_up(x + 14.0, (top + bottom) / 2.0, ya.label, 10.5, INK2);
    Panel { xs, ys, left, right, bottom }
}

/// Box plot at category position `pos`: box = quartiles, whiskers = furthest point within 1.5 IQR,
/// dots = points outside; the median value is written beside the box.
pub fn boxplot(s: &mut Svg, p: &Panel, pos: f64, data: &[f64], color: &str, label_fmt: &dyn Fn(f64) -> String) {
    let d = crate::util::sorted(data.to_vec());
    if d.is_empty() {
        return;
    }
    let q = |x| crate::util::quantile(&d, x);
    let (q1, med, q3) = (q(0.25), q(0.5), q(0.75));
    let iqr = q3 - q1;
    let lo = d.iter().copied().find(|v| *v >= q1 - 1.5 * iqr).unwrap();
    let hi = d.iter().rev().copied().find(|v| *v <= q3 + 1.5 * iqr).unwrap();
    let cx = p.xs.map(pos);
    let bw = ((p.right - p.left) / ((p.xs.hi - p.xs.lo) * 2.2)).min(34.0);
    let (y1, y3) = (p.ys.map(q3), p.ys.map(q1));
    s.line(cx, p.ys.map(hi), cx, y1, color, 1.2, "");
    s.line(cx, y3, cx, p.ys.map(lo), color, 1.2, "");
    s.line(cx - bw / 4.0, p.ys.map(hi), cx + bw / 4.0, p.ys.map(hi), color, 1.2, "");
    s.line(cx - bw / 4.0, p.ys.map(lo), cx + bw / 4.0, p.ys.map(lo), color, 1.2, "");
    let tip = format!("median {}, quartiles {} to {}, n = {}", label_fmt(med), label_fmt(q1), label_fmt(q3), d.len());
    s.rect_outline(cx - bw / 2.0, y1, bw, y3 - y1, color, 0.35, color, &tip);
    s.line(cx - bw / 2.0, p.ys.map(med), cx + bw / 2.0, p.ys.map(med), INK, 1.6, "");
    for v in d.iter().filter(|v| **v < lo || **v > hi) {
        s.circle(cx, p.ys.map(*v), 2.0, color, 0.7, &label_fmt(*v));
    }
    s.text(cx + bw / 2.0 + 3.0, p.ys.map(med) + 3.5, &label_fmt(med), 9.0, INK, "start", false);
}

pub enum Swatch {
    Dot,
    Block,
    Line,
}

/// One legend row starting at (x, y); text stays in ink, the swatch carries the colour.
pub fn legend(s: &mut Svg, x: f64, y: f64, items: &[(&str, String)], kind: Swatch) -> f64 {
    let (mut cx, mut y) = (x, y);
    for (color, label) in items {
        let width = 17.0 + 6.0 * label.chars().count() as f64 + 16.0;
        if cx > x && cx + width > s.w - 8.0 {
            cx = x;
            y += 18.0;
        }
        match kind {
            Swatch::Dot => s.circle(cx + 5.0, y - 3.5, 4.5, color, 1.0, ""),
            Swatch::Block => s.rect(cx, y - 9.0, 11.0, 11.0, color, 1.0, 2.0, ""),
            Swatch::Line => s.line(cx, y - 3.5, cx + 14.0, y - 3.5, color, 2.0, ""),
        }
        s.text(cx + 17.0, y, label, 10.0, INK, "start", false);
        cx += width;
    }
    y
}
