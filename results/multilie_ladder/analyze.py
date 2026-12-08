"""Check the two-lie run on the ladder networks against results/ladder, then count what a second lie adds.

Usage (from the repository root):  python results/multilie_ladder/analyze.py
Reads results/multilie_ladder/goals.csv if it exists, otherwise every finished part file (partial run).
Writes results/multilie_ladder/analysis.md. Exits with code 1 if any check fails.

Checks, per network matched by (size, mode, vuln_frac, seed):
  1. same goal names as the ladder, and the same router count as results/ladder/networks.csv;
  2. lb_0_lies reachable <=> ladder C2_lb reachable, values equal within 1e-6;
  3. lb_1_lie reachable <=> ladder C3_lb reachable, and lb_1_lie <= C3_lb + 1e-6. The ladder keeps the
     one-lie scenario with the lowest (UB, LB) (better() in crates/ospfag/src/engine.rs); this search
     keeps the lowest LB over all one-lie plans, so lb_1_lie may be lower than C3_lb, never higher;
  4. lb_2_lies <= lb_1_lie <= lb_0_lies wherever reachable (more lies never cost more).
"""
import csv
import glob
import os
import statistics
import sys
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.dirname(HERE)
TOL = 1e-6


def rows_of(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def val(s):
    return float(s) if s != "" else None


def main():
    goals_csv = os.path.join(HERE, "goals.csv")
    if os.path.exists(goals_csv):
        ml, source = rows_of(goals_csv), "goals.csv (complete run)"
    else:
        ml = [r for p in sorted(glob.glob(os.path.join(HERE, "parts", "*.csv"))) for r in rows_of(p)]
        source = "part files (partial run)"
    lad = {(r["size"], r["mode"], r["vuln_frac"], r["seed"], r["goal"]): r for r in rows_of(os.path.join(RES, "ladder", "goals.csv"))}
    nets = {(r["size"], r["mode"], r["vuln_frac"], r["seed"]): r for r in rows_of(os.path.join(RES, "ladder", "networks.csv"))}
    lad_goals = defaultdict(set)
    for (s, m, v, d, g) in lad:
        lad_goals[(s, m, v, d)].add(g)

    errors = []
    by_net = defaultdict(list)
    for r in ml:
        by_net[(r["size"], r["mode"], r["vuln_frac"], r["seed"])].append(r)
    for net, rs in by_net.items():
        if net not in nets:
            errors.append(f"{net}: network not in ladder/networks.csv")
            continue
        if {r["goal"] for r in rs} != lad_goals[net]:
            errors.append(f"{net}: goals differ: {sorted(r['goal'] for r in rs)} vs {sorted(lad_goals[net])}")
        if any(r["routers"] != nets[net]["routers"] for r in rs):
            errors.append(f"{net}: routers {rs[0]['routers']} vs ladder {nets[net]['routers']}")

    lower_than_c3 = 0
    for r in ml:
        key = (r["size"], r["mode"], r["vuln_frac"], r["seed"], r["goal"])
        L = lad.get(key)
        if L is None:
            continue
        b0, b1, b2 = val(r["lb_0_lies"]), val(r["lb_1_lie"]), val(r["lb_2_lies"])
        c2, c3 = val(L["C2_lb"]), val(L["C3_lb"])
        if (b0 is None) != (c2 is None) or (b0 is not None and abs(b0 - c2) > TOL):
            errors.append(f"{key}: lb_0_lies {b0} vs C2_lb {c2}")
        if (b1 is None) != (c3 is None) or (b1 is not None and b1 > c3 + TOL):
            errors.append(f"{key}: lb_1_lie {b1} vs C3_lb {c3}")
        elif b1 is not None and b1 < c3 - TOL:
            lower_than_c3 += 1
        seq = [x for x in (b0, b1, b2) if x is not None]
        if (b0 is not None and b1 is None) or (b1 is not None and b2 is None) or seq != sorted(seq, reverse=True):
            errors.append(f"{key}: not monotone: {b0}, {b1}, {b2}")

    out = [f"# Two own-link lies on the ladder networks\n", f"Source: {source}. Networks: {len(by_net)}. Goals: {len(ml)}.\n"]
    out.append("## Checks against results/ladder\n")
    if errors:
        out.append(f"FAILED: {len(errors)} mismatches.\n")
        out += [f"- {e}" for e in errors[:200]]
        text = "\n".join(out) + "\n"
        open(os.path.join(HERE, "analysis.md"), "w").write(text)
        print(text)
        sys.exit(1)
    out.append("All checks passed: same goals and router counts; 0-lie LB equals C2 LB; reachable with one lie exactly when C3 is; "
               f"lb_1_lie <= C3_lb everywhere ({lower_than_c3} goals strictly lower, because the ladder keeps the lowest-(UB, LB) "
               "scenario and this search the lowest LB); LB never rises with more lies.\n")

    def first(r):
        return lad[(r["size"], r["mode"], r["vuln_frac"], r["seed"], r["goal"])]["first_level"]

    new = [r for r in ml if r["lb_1_lie"] == "" and r["lb_2_lies"] != ""]
    cheaper = [r for r in ml if r["lb_1_lie"] != "" and val(r["lb_2_lies"]) < val(r["lb_1_lie"]) - 1e-9]
    drops = [val(r["lb_1_lie"]) - val(r["lb_2_lies"]) for r in cheaper]
    rel = [100 * (val(r["lb_1_lie"]) - val(r["lb_2_lies"])) / val(r["lb_1_lie"]) for r in cheaper if val(r["lb_1_lie"]) > 0]

    out.append("## What the second lie adds\n")
    out.append(f"- Goals made reachable by a second lie (lb_2_lies set, lb_1_lie empty): {len(new)}")
    out.append(f"  - by ladder first_level: {dict(sorted(Counter(first(r) for r in new).items()))}")
    out.append(f"- Goals whose LB a second lie lowers: {len(cheaper)}")
    if cheaper:
        out.append(f"  - drop in cost units: median {statistics.median(drops):.6f}, max {max(drops):.6f}")
        if rel:
            out.append(f"  - drop relative to the one-lie LB: median {statistics.median(rel):.1f} %, max {max(rel):.1f} %")
        out.append(f"  - by ladder first_level: {dict(sorted(Counter(first(r) for r in cheaper).items()))}")
    out.append(f"- Ladder first_level of all goals searched: {dict(sorted(Counter(first(r) for r in ml).items()))}\n")

    out.append("| Access routers | Filters | Vuln frac | Networks | Goals | Reachable with 0 / 1 / 2 lies | Lie 2 makes reachable | Lie 2 lowers LB |")
    out.append("|---|---|---|---|---|---|---|---|")
    groups = sorted({(int(r["size"]), r["mode"], r["vuln_frac"]) for r in ml})
    for (s, m, v) in groups:
        sub = [r for r in ml if int(r["size"]) == s and r["mode"] == m and r["vuln_frac"] == v]
        n_net = len({r["seed"] for r in sub})
        reach = " / ".join(str(sum(1 for r in sub if r[c] != "")) for c in ("lb_0_lies", "lb_1_lie", "lb_2_lies"))
        nn = sum(1 for r in new if int(r["size"]) == s and r["mode"] == m and r["vuln_frac"] == v)
        nc = sum(1 for r in cheaper if int(r["size"]) == s and r["mode"] == m and r["vuln_frac"] == v)
        out.append(f"| {s} | {m} | {v} | {n_net} | {len(sub)} | {reach} | {nn} | {nc} |")
    text = "\n".join(out) + "\n"
    open(os.path.join(HERE, "analysis.md"), "w").write(text)
    print(text)


if __name__ == "__main__":
    main()
