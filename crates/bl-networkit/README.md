# bl-networkit: baseline BL4 (NetworKit's dynamic shortest paths)

BL4 compares our per-router shortest paths (`ospfag::routing::{compute, update}`) with NetworKit's
dynamic shortest-path classes, on the routing graph only. It checks that the distances are equal
after every event and times both sides.

## How to run

From the project root, with Docker running:

```sh
CARGO_TARGET_DIR=target/bl-networkit cargo run --release -p bl-networkit -- bench   # full run, writes results/bl_networkit/
CARGO_TARGET_DIR=target/bl-networkit cargo run --release -p bl-networkit -- check   # correctness only, 1 repeat, writes only check_log.txt
```

`bench` takes about two minutes. It builds the image `ospfag-networkit:1` from
`baselines/networkit/` first (Docker's cache makes this quick when nothing changed), starts one
container, runs every network through it, and removes the container at the end.

Options (both commands): `--sizes 4,8,16,32,64,128,256` (access routers of the generated
networks), `--seeds 1,2,3`, `--no-real` (skip the real maps), `--events 40`, `--repeats R`
(default 3 for bench, 1 for check), `--out DIR` (default `results/bl_networkit`).

Exit code: 0 when NetworKit's DynAPSP (with rebuilds) and static APSP equal our distances
everywhere and our update equals our compute after every event; 1 otherwise; 2 on errors.
DynDijkstra's wrong distances (see below) are counted and printed but do not change the exit code.

Other experiments may share the machine. Final timing numbers should come from a rerun of
`bench` on an idle machine.

## Files

- `baselines/networkit/Dockerfile`: `python:3.12-slim` pinned by digest, `networkit==11.3` and its
  dependencies pinned by version. `/opt/bl-networkit/VERSIONS` in the image lists them.
- `baselines/networkit/nk_adapter.py`: runs inside the container. Reads the graph and the events
  (JSON), replays them on NetworKit, writes times (JSON) and distances (binary).
- `baselines/networkit/dyndijkstra_bug.py`: two small graphs on which DynDijkstra is wrong (below).
  Run it with `docker run --rm ospfag-networkit:1 python /opt/bl-networkit/dyndijkstra_bug.py`.
- Output in `results/bl_networkit/`: `events.csv` (one row per event and network), `summary.md`,
  `summary.json`, `bench_log.txt` (or `check_log.txt`), and `runs/<network>.in.json` /
  `.out.json` (the exact adapter input and its raw output, all repeats).

## Networks and events

- Generated company networks: `ospfag::generate::enterprise` with `acl_mode: "planted"`,
  `n_access` 4 to 256 (11 to 327 routers), seeds 1, 2, 3.
- Real maps: one file per map in `inputs/real/` (`*_policy_s1.json`; the routing graph does not
  depend on the filters or the seed): 6 Rocketfuel maps (79 to 315 routers) and 10 Topology Zoo maps
  (11 to 197 routers).
- Router index: the order of `net.routers.keys()`.
- Routing graph: one arc per direction of each usable link (`Link::usable()`), weight `cost_ab`
  for a->b and `cost_ba` for b->a.
- 40 events per network, in pairs that put the network back as it was: fail a link, then repair
  it; set one direction's cost to a random value in 1..65535, then restore it; set it to 1, then
  restore it. The three kinds take turns; the link and the direction are drawn with
  `ospfag::generate::Rng`, seeded from a fixed base seed and the network name, so every run gets
  the same events.
- Both sides get the same events. We apply them to the `Network` with `Network::apply`; the arcs
  that change (old and new weight) are what NetworKit is told.

## What is compared

After every event (and in the start state), every source-target distance of each NetworKit
result is compared with ours, unreachable pairs included (NetworKit marks them with the largest
double; we use `INF`). Ours is `routing::update` applied event by event; it is also checked
against `routing::compute` on the changed network (whole `Routing` equal: distances, next hops
and arcs).

The comparison is **distances only**. NetworKit gives distances. Our update also keeps the
equal-cost next-hop sets, and our times include building them.

## NetworKit classes and the events they support

NetworKit 11.3 has four dynamic shortest-path classes in `networkit.distance`: `DynDijkstra`
(weighted, one source), `DynBFS` (unweighted), `DynAPSP` (all pairs) and
`DynPrunedLandmarkLabeling` (unweighted). Our graph is weighted and directed, so `DynDijkstra` and
`DynAPSP` apply. What each one accepts was read from the 11.3 source and is also checked by a
small probe on every run (its result is a table in `summary.md`):

- `DynAPSP.update` accepts only `EDGE_ADDITION` and `EDGE_WEIGHT_INCREMENT` with a negative
  increment; anything else raises "event type not allowed. Edge insertions and edge weight
  decreases only."
- `DynDijkstra.updateBatch` accepts additions, removals and weight changes. It reads the event's
  weight as the new weight, so `EDGE_WEIGHT_UPDATE` is the right type; `EDGE_WEIGHT_INCREMENT`
  gives wrong distances.

How they are used (the graph is always changed first, then the class is told):

- **DynAPSP, the BL4 NetworKit result.** A repair is passed as two additions, one arc at a time.
  A cost decrease is one negative increment. A failure (arc removal) or a cost increase is not
  supported, so the instance is rebuilt from scratch with `run()`, as a user of the library would
  have to do. These events are marked `nk_dynapsp_rebuilt` and their time is the rebuild time.
  (From the source: `DynAPSP.run()` makes a new `Dijkstra` with path storage for every source,
  while static `APSP.run()` reuses one without it, so a rebuild is slower than static APSP.)
- **Static APSP**: run from scratch after every event (the from-scratch reference).
- **DynDijkstra**: one instance per source router, kept through the whole event sequence; every
  event goes to `updateBatch` of every instance. A second set of instances, built fresh on the
  graph just before each event and then given the event, shows whether one update from a correct
  state is right (*DynDijkstra-fresh*, correctness only, not timed).

## DynDijkstra gives wrong distances

On these graphs NetworKit 11.3's `DynDijkstra` returns wrong distances after some events, also
when it starts from a fresh, correct state; the wrong values can be too small or too large. The
counts are in `summary.md`. DynAPSP and static APSP have no differences, so the graph and the
events given to NetworKit are right; the error is in DynDijkstra. `DynDijkstra.cpp` in NetworKit's
master branch was the same as in 11.3 when checked on 2026-11-29.

`baselines/networkit/dyndijkstra_bug.py` has two cases, cut down from runs here by removing edges
while the error remained:

- **A**, undirected, 14 nodes: remove one edge. Node 5's distance must rise from 3600 to 3800;
  DynDijkstra keeps 3600. (NetworKit's own DynDijkstra deletion tests use one 8-node hand-made
  graph and random graphs whose weights are all 1.)
- **B**, directed, 6 nodes: add two arcs (a repair). DynDijkstra then gives the source a distance
  of 20 to itself.

The script also runs a line-by-line Python port of `DynDijkstra::updateBatch`. The port gives the
same wrong values. The error is in its special case for a node that was already settled in this
update and comes off the queue again with its current distance: it only recounts shortest paths,
does not check the distance again, and, when the count changed, queues almost every out-neighbour
(the source included, which has no special case). With that special case turned off, the port is
right on both graphs. This locates the error on these examples; it is not a tested fix.

Because of this, DynDijkstra's times are reported for reference only, and DynAPSP (with rebuilds)
is the NetworKit result that BL4 compares against.

## How times are taken

- NetworKit: inside the container, `time.perf_counter_ns` around the update or run calls only
  (not Docker, JSON, graph edits or reading distances out). One thread
  (`setNumberOfThreads(1)`, `OMP_NUM_THREADS=1`). Python's garbage collector is off.
- Ours: `std::time::Instant` around `routing::update` and `routing::compute`, release build, one
  thread, on the host.
- The whole event sequence is replayed 3 times on both sides from the start; each event's time is
  the minimum of the 3.
- `summary.md` gives medians and p90 by network size, split by whether DynAPSP could update or had
  to rebuild, and by kind of arc change.

## Limits

- Distances only; NetworKit's numbers do not include next hops, ours do.
- NetworKit runs in Linux in Docker Desktop's VM; our code runs on the Windows host. Same CPU,
  different operating systems.
- NetworKit is driven from Python, its own interface: DynAPSP pays one Python call per arc or per
  rebuild, DynDijkstra one per source (`summary.json` has the cost of the same loop with empty
  batches).
- DynAPSP's times for failures and cost increases are rebuild times, not update times.
- Our `routing::update` rebuilds the arc list from the `Network` and finds the changed arcs
  itself, and it copies the whole distance and next-hop tables; NetworKit is handed the changed
  arcs.
- Generated networks are dual-homed, so single failures there never cut a router off;
  `summary.md` reports how many unreachable pairs were compared in total.
- The events are single-link changes only (no batches of several links).
