"""BL4 adapter: replay routing-graph events on NetworKit's dynamic shortest-path classes.

Run inside the ospfag-networkit image by crates/bl-networkit:

    python /opt/bl-networkit/nk_adapter.py IN.json OUT.json DIST.bin

IN.json (written by bl-networkit):
    {"n": routers, "arcs": [[u, v, w], ...], "events": [[[u, v, old, new], ...], ...], "repeats": R}
    Each event is the list of arcs it changes; old or new is null when the arc is absent.

For every event the graph is changed first, then each NetworKit class is told about the change,
in the way the library expects:

  DynDijkstra (one instance per source router): the whole event goes to updateBatch as
      EDGE_ADDITION / EDGE_REMOVAL / EDGE_WEIGHT_UPDATE (new weight) events.
  DynAPSP: its update() accepts only EDGE_ADDITION and EDGE_WEIGHT_INCREMENT with a negative
      increment (it throws on anything else). An event with only those is passed arc by arc
      (change one arc of the graph, call update, next arc). An event that removes an arc or raises
      a weight is not supported, so the instance is rebuilt from scratch with run(), and the
      event is marked as rebuilt.
  APSP (static): run from scratch on the changed graph.

Only the update / run calls are timed (time.perf_counter_ns); graph edits, JSON and distance
extraction are not. NetworKit runs with one thread. Every event sequence is replayed R times from
the start; all times are written, the caller takes the minimum.

DIST.bin: distances of repeat 0, for the start state and after every event, each state as four
n*n little-endian int32 matrices, row = source: DynDijkstra (the long-lived instances), DynAPSP,
static APSP, and DynDijkstra *fresh* (new instances built on the graph just before the event, then
told about the event only; this shows whether one update from a correct state is right; in the
start state it repeats the first matrix).
-1 means unreachable; -2 means a value that is not a whole number in 0..2^31-1 (counted as a
difference by the caller, never expected: all weights are whole numbers).
"""

import gc
import json
import platform
import sys
import time

import numpy as np
import networkit as nk

T = nk.dynamics.GraphEventType
GE = nk.dynamics.GraphEvent


def encode(m):
    a = np.asarray(m, dtype=np.float64)
    unreach = ~(a < 1e300)  # NetworKit marks unreachable with the largest double
    r = np.rint(a)
    bad = (~unreach) & ((r != a) | (r < 0) | (r > 2**31 - 1))
    bad |= np.isnan(a)
    out = np.where(unreach, -1, np.where(bad, -2, r)).astype("<i4")
    return out.tobytes(), int(bad.sum())


def build(n, arcs):
    g = nk.Graph(n, weighted=True, directed=True)
    for u, v, w in arcs:
        g.addEdge(u, v, w)
    return g


def edit(g, u, v, old, new):
    if old is None:
        g.addEdge(u, v, new)
    elif new is None:
        g.removeEdge(u, v)
    else:
        g.setWeight(u, v, new)


def kind(old, new):
    if old is None and new is None:
        return "none"
    if old is None:
        return "add"
    if new is None:
        return "remove"
    if new > old:
        return "increase"
    if new < old:
        return "decrease"
    return "none"


def probe():
    """Which event types each dynamic class accepts, on a small directed graph: for each type the
    graph is changed, the class is told, and its distances are checked against static APSP."""
    arcs = [(0, 1, 1), (1, 2, 1), (0, 2, 5), (2, 3, 1), (3, 0, 1), (1, 0, 1), (2, 1, 1)]
    cases = [  # (name, event type, u, v, event weight, graph edit)
        ("EDGE_ADDITION", T.EDGE_ADDITION, 0, 3, 1.0, lambda g: g.addEdge(0, 3, 1.0)),
        ("EDGE_REMOVAL", T.EDGE_REMOVAL, 1, 2, 0.0, lambda g: g.removeEdge(1, 2)),
        ("EDGE_WEIGHT_UPDATE (increase)", T.EDGE_WEIGHT_UPDATE, 1, 2, 10.0, lambda g: g.setWeight(1, 2, 10.0)),
        ("EDGE_WEIGHT_UPDATE (decrease)", T.EDGE_WEIGHT_UPDATE, 0, 2, 1.0, lambda g: g.setWeight(0, 2, 1.0)),
        ("EDGE_WEIGHT_INCREMENT (positive)", T.EDGE_WEIGHT_INCREMENT, 1, 2, 9.0, lambda g: g.increaseWeight(1, 2, 9.0)),
        ("EDGE_WEIGHT_INCREMENT (negative)", T.EDGE_WEIGHT_INCREMENT, 0, 2, -4.0, lambda g: g.increaseWeight(0, 2, -4.0)),
    ]
    res = []
    for name, typ, u, v, w, change in cases:
        for cls in ("DynDijkstra", "DynAPSP"):
            g = build(4, arcs)
            if cls == "DynDijkstra":
                algs = [nk.distance.DynDijkstra(g, s) for s in range(4)]
            else:
                algs = [nk.distance.DynAPSP(g)]
            for a in algs:
                a.run()
            change(g)
            try:
                for a in algs:
                    a.updateBatch([GE(typ, u, v, w)])
                if cls == "DynDijkstra":
                    got = [a.getDistances() for a in algs]
                else:
                    got = algs[0].getDistances()
                ref = nk.distance.APSP(g)
                ref.run()
                ok = encode(got)[0] == encode(ref.getDistances())[0]
                res.append({"event": name, "class": cls, "outcome": "accepted" if ok else "accepted, wrong distances"})
            except Exception as e:  # the library raises RuntimeError for unsupported types
                res.append({"event": name, "class": cls, "outcome": f"raised {type(e).__name__}: {e}"})
    return res


def versions():
    v = {"networkit": nk.__version__, "python": platform.python_version(), "numpy": np.__version__,
         "threads": nk.engineering.getMaxNumberOfThreads()}
    try:
        with open("/opt/bl-networkit/VERSIONS") as f:
            v["image_versions"] = f.read().strip().splitlines()
    except OSError:
        pass
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("model name"):
                    v["cpu"] = line.split(":", 1)[1].strip()
                    break
    except OSError:
        pass
    return v


def main(inp, outp, distp):
    nk.engineering.setNumberOfThreads(1)
    nk.engineering.setLogLevel("ERROR")
    with open(inp) as f:
        spec = json.load(f)
    n, arcs, events, repeats = spec["n"], spec["arcs"], spec["events"], spec["repeats"]
    gc.disable()
    clock = time.perf_counter_ns
    reps = []
    bad_total = 0
    dist_file = open(distp, "wb")
    for rep in range(repeats):
        g_dd = build(n, arcs)  # graph seen by the DynDijkstra instances and the static APSP
        g_ap = build(n, arcs)  # graph seen by DynAPSP (it is told about arcs one at a time)
        t0 = clock()
        dds = [nk.distance.DynDijkstra(g_dd, s) for s in range(n)]
        for d in dds:
            d.run()
        t1 = clock()
        ap = nk.distance.DynAPSP(g_ap)
        ap.run()
        t2 = clock()
        st = nk.distance.APSP(g_dd)
        st.run()
        t3 = clock()
        # cost of n calls into updateBatch with an empty batch (Python-to-C++ call overhead only)
        t4 = clock()
        for d in dds:
            d.updateBatch([])
        t5 = clock()
        r = {"init_dyndijkstra_ns": t1 - t0, "init_dynapsp_ns": t2 - t1, "init_apsp_ns": t3 - t2,
             "empty_batch_calls_ns": t5 - t4, "events": []}

        def dump(fresh):
            nonlocal bad_total
            dd = [d.getDistances(asarray=True) for d in dds]
            for m in (dd, ap.getDistances(asarray=True), st.getDistances(asarray=True),
                      dd if fresh is None else fresh):
                b, bad = encode(m)
                bad_total += bad
                dist_file.write(b)

        cur = {(u, v): w for u, v, w in arcs}  # arcs before the event (for the fresh check)
        if rep == 0:
            dump(None)
        for ev in events:
            kinds = [kind(old, new) for (_, _, old, new) in ev]
            live = [(u, v, old, new) for (u, v, old, new), k in zip(ev, kinds) if k != "none"]
            # DynDijkstra: change the graph, then one updateBatch per source
            batch = []
            for u, v, old, new in live:
                edit(g_dd, u, v, old, new)
                if old is None:
                    batch.append(GE(T.EDGE_ADDITION, u, v, new))
                elif new is None:
                    batch.append(GE(T.EDGE_REMOVAL, u, v, 0.0))
                else:
                    batch.append(GE(T.EDGE_WEIGHT_UPDATE, u, v, new))
            t0 = clock()
            if batch:
                for d in dds:
                    d.updateBatch(batch)
            dd_ns = clock() - t0
            # DynAPSP: insertions and weight decreases only; anything else forces a rebuild
            rebuilt = any(k in ("remove", "increase") for k in kinds)
            ap_ns = 0
            calls = 0
            if rebuilt:
                for u, v, old, new in live:
                    edit(g_ap, u, v, old, new)
                t0 = clock()
                ap.run()
                ap_ns = clock() - t0
            else:
                for u, v, old, new in live:
                    edit(g_ap, u, v, old, new)
                    e = GE(T.EDGE_ADDITION, u, v, new) if old is None else \
                        GE(T.EDGE_WEIGHT_INCREMENT, u, v, new - old)
                    t0 = clock()
                    ap.update(e)
                    ap_ns += clock() - t0
                    calls += 1
            # static APSP from scratch on the changed graph
            st = nk.distance.APSP(g_dd)
            t0 = clock()
            st.run()
            st_ns = clock() - t0
            r["events"].append({"kinds": kinds, "dyndijkstra_ns": dd_ns, "dynapsp_ns": ap_ns,
                                "dynapsp_rebuilt": rebuilt, "dynapsp_update_calls": calls,
                                "apsp_scratch_ns": st_ns})
            if rep == 0:
                # fresh check (not timed): new DynDijkstra instances on the graph before the event,
                # so this event's update starts from a correct state
                g_f = build(n, [(u, v, w) for (u, v), w in cur.items()])
                fresh = [nk.distance.DynDijkstra(g_f, s) for s in range(n)]
                for d in fresh:
                    d.run()
                for u, v, old, new in live:
                    edit(g_f, u, v, old, new)
                if batch:
                    for d in fresh:
                        d.updateBatch(batch)
                dump([d.getDistances(asarray=True) for d in fresh])
                del fresh, g_f
            for u, v, old, new in live:
                if new is None:
                    del cur[(u, v)]
                else:
                    cur[(u, v)] = new
        reps.append(r)
        del dds, ap, st
        gc.collect()
    dist_file.close()
    out = {"versions": versions(), "probe": probe(), "n": n, "arcs": len(arcs), "events": len(events),
           "repeats": reps, "non_integral_values": bad_total}
    with open(outp, "w") as f:
        json.dump(out, f)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3])
