#!/usr/bin/env python3
"""BL5 adapter: runs INSIDE the batfish/allinone container and uses only pybatfish (the tool's own
client). It reads a job file written by `bl-batfish`, asks Batfish for routes and two-direction
traces, and writes the raw answers as JSON. All comparison logic is in the Rust crate.

usage: python3 bf_adapter.py JOB.json OUT.json

Job format (paths are container paths):
  {"network": str,
   "routers": [batfish node names],
   "snapshots": [{"id": str, "dir": str} | {"id": str, "fork_of": str, "deactivate": [[node, iface], ...]}],
   "questions": [{"qid": str, "sources": [host node names], "dst": ip, "dport": int, "sport": int}],
   "chunk": int, "diagnostics": bool}

bidirectionalTraceroute traces one flow per start location. With maxTraces unset it returns at most
32 forward traces per question IN TOTAL, silently dropping flows and ECMP branches (observed with
this image), so every question passes maxTraces=MAX_TRACES explicitly; an answer that still
reaches MAX_TRACES forward traces is split in two and asked again.
"""
import json
import logging
import sys
import time

from pybatfish.client.session import Session
from pybatfish.datamodel import HeaderConstraints, Interface

logging.getLogger("pybatfish").setLevel(logging.WARNING)

MAX_TRACES = 100000


def trace_info(traces):
    """Dispositions and hop node lists of a list of Trace objects (None if not computed)."""
    if traces is None:
        return None, None
    disp = [str(t.disposition) for t in traces]
    hops = [[h.node for h in t.hops] for t in traces]
    return disp, hops


def records(frame, cols=None):
    cols = cols or list(frame.columns)
    return [{c: (None if r[c] is None else str(r[c])) for c in cols} for _, r in frame.iterrows()]


def run_snapshot(bf, job, snap):
    name = snap["id"]
    res = {"id": name}
    t0 = time.perf_counter()
    if "fork_of" in snap:
        bf.fork_snapshot(snap["fork_of"], name, overwrite=True,
                         deactivate_interfaces=[Interface(h, i) for h, i in snap["deactivate"]])
    else:
        bf.init_snapshot(snap["dir"], name=name, overwrite=True)
    res["init_s"] = time.perf_counter() - t0
    bf.set_snapshot(name)

    # routes: the first data-plane question, so this time includes computing the data plane
    t0 = time.perf_counter()
    rf = bf.q.routes(nodes="/^(" + "|".join(job["routers"]) + ")$/").answer().frame()
    res["routes_s"] = time.perf_counter() - t0
    # Next_Hop is a NextHop object (NextHopInterface has .interface and .ip)
    res["routes"] = [[r["Node"], r["Network"], str(getattr(r["Next_Hop"], "ip", None)),
                      str(getattr(r["Next_Hop"], "interface", None)), str(r["Protocol"]), int(r["Metric"])]
                     for _, r in rf.iterrows()]

    t0 = time.perf_counter()
    answers = {}
    stats = {"questions": 0, "splits": 0, "capped": [], "traces": 0}

    def ask(srcs, hc, qid):
        stats["questions"] += 1
        f = bf.q.bidirectionalTraceroute(startLocation=",".join(srcs), headers=hc,
                                         maxTraces=MAX_TRACES).answer().frame()
        if sum(len(r["Forward_Traces"]) for _, r in f.iterrows()) >= MAX_TRACES:
            if len(srcs) > 1:
                stats["splits"] += 1
                h = len(srcs) // 2
                return ask(srcs[:h], hc, qid) + ask(srcs[h:], hc, qid)
            stats["capped"].append([qid, srcs[0]])  # one source alone reached the cap: may be cut
        rows = []
        for _, r in f.iterrows():
            ff = r["Forward_Flow"]
            fd, fh = trace_info(r["Forward_Traces"])
            rd, rh = trace_info(r["Reverse_Traces"])
            stats["traces"] += len(fd or []) + len(rd or [])
            rows.append({"src_node": ff.ingressNode, "src_ip": str(ff.srcIp), "dst_ip": str(ff.dstIp),
                         "fwd": fd, "fwd_hops": fh, "ret": rd, "ret_hops": rh})
        return rows

    for q in job["questions"]:
        hc = HeaderConstraints(dstIps=q["dst"], ipProtocols=["tcp"], srcPorts=str(q["sport"]),
                               dstPorts=str(q["dport"]))
        srcs, k = q["sources"], job["chunk"]
        answers[q["qid"]] = [row for i in range(0, len(srcs), k) for row in ask(srcs[i:i + k], hc, q["qid"])]
    res["reach_s"] = time.perf_counter() - t0
    res.update(stats)
    res["answers"] = answers

    if job.get("diagnostics") and "fork_of" not in snap:
        # parse and conversion checks (not timed as part of BL5)
        res["parse_status"] = records(bf.q.fileParseStatus().answer().frame())
        res["init_issues"] = records(bf.q.initIssues().answer().frame())
        res["parse_warnings"] = records(bf.q.parseWarning().answer().frame())
        res["ospf_sessions"] = records(bf.q.ospfSessionCompatibility().answer().frame())
    return res


def main(job_path, out_path):
    with open(job_path) as fh:
        job = json.load(fh)
    bf = Session(host="localhost")
    bf.set_network(job["network"])
    out = {"network": job["network"], "snapshots": []}
    try:
        for snap in job["snapshots"]:
            out["snapshots"].append(run_snapshot(bf, job, snap))
    finally:
        for snap in reversed(job["snapshots"]):
            try:
                bf.delete_snapshot(snap["id"])
            except Exception:  # snapshot may not exist if its init failed
                pass
    with open(out_path, "w") as fh:
        json.dump(out, fh)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
