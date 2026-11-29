"""Two small, self-contained cases where NetworKit's DynDijkstra returns wrong distances.

    docker run --rm ospfag-networkit:1 python /opt/bl-networkit/dyndijkstra_bug.py

Both come from bl-networkit runs and were cut down by removing edges one by one as long as the
error remained. In both, the graph is changed first and the change is then passed to
updateBatch, as NetworKit's own tests do.

Case A, undirected weighted graph (14 nodes, 16 edges, source 0), from the Rocketfuel map AS6461
(first link failure): remove edge 0-2. Node 5 hangs off node 11 by an edge of weight 800; the
distance of 11 rises from 2800 to 3000, so the distance of 5 must rise from 3600 to 3800, but
DynDijkstra keeps 3600.

Case B, directed weighted graph (6 nodes, source 4, which reaches nothing yet), from a generated
company network (a link repair): add arcs 3->4 and 4->3 (weight 10). DynDijkstra then reports
distance 20 from the source to itself.

The script also runs a line-by-line Python port of DynDijkstra::updateBatch (NetworKit 11.3,
with tlx's binary addressable heap). The port gives the same wrong values. Its special case
for a node that was already settled in this update and comes off the queue again with its
current distance (`color[current] == BLACK && updateDistances[current] == distances[current]`)
only recounts shortest paths: it does not check the distance again, and when the count changed
it queues every out-neighbour z with distances[current] + w >= distances[z] (the source has no
special case, so it can be queued and given a non-zero distance). With that special case turned
off, the port gives the right values on both graphs. This locates the error on these examples;
it is not offered as a tested fix for NetworKit.
"""

import sys

import networkit as nk

T = nk.dynamics.GraphEventType
INF = sys.float_info.max
# (name, directed, nodes, source, edges or arcs (u, v, w), event: (kind, [(u, v, w), ...]))
CASES = [
    ("A: undirected, remove edge 0-2", False, 14, 0,
     [(0, 1, 200), (0, 2, 350), (1, 3, 250), (2, 4, 200), (3, 4, 300), (3, 12, 200), (4, 8, 400),
      (5, 11, 800), (6, 9, 300), (6, 10, 250), (6, 11, 1250), (7, 8, 400), (8, 9, 300), (8, 13, 500),
      (9, 13, 300), (10, 12, 850)],
     ("remove", [(0, 2, 0.0)])),
    ("B: directed, add arcs 3->4 and 4->3", True, 6, 4,
     [(0, 1, 10), (1, 4, 30), (2, 1, 10), (3, 0, 10), (3, 2, 10), (3, 5, 10), (5, 0, 39)],
     ("add", [(3, 4, 10.0), (4, 3, 10.0)])),
]


class Heap:
    """tlx::DAryAddressableIntHeap with arity 2; key[a] < key[b] is the order."""

    def __init__(self, key):
        self.h, self.pos, self.key = [], {}, key

    def lt(self, a, b):
        return self.key[a] < self.key[b]

    def push(self, k):
        self.pos[k] = len(self.h)
        self.h.append(k)
        self.up(len(self.h) - 1)

    def update(self, k):
        if k not in self.pos:
            self.push(k)
        elif self.pos[k] and self.lt(k, self.h[(self.pos[k] - 1) // 2]):
            self.up(self.pos[k])
        else:
            self.down(self.pos[k])

    def up(self, k):
        v, p = self.h[k], (k - 1) // 2
        while k > 0 and not self.lt(self.h[p], v):
            self.h[k] = self.h[p]
            self.pos[self.h[k]] = k
            k, p = p, (p - 1) // 2
        self.pos[v], self.h[k] = k, v

    def down(self, k):
        v = self.h[k]
        while True:
            c = 2 * k + 1
            if c >= len(self.h):
                break
            if c + 1 < len(self.h) and self.lt(self.h[c + 1], self.h[c]):
                c += 1
            if not self.lt(self.h[c], v):
                break
            self.h[k] = self.h[c]
            self.pos[self.h[k]] = k
            k = c
        self.pos[v], self.h[k] = k, v

    def extract_top(self):
        top = self.h[0]
        self.h[0], self.h[-1] = self.h[-1], self.h[0]
        self.pos[self.h[0]] = 0
        del self.pos[self.h[-1]]
        self.h.pop()
        if self.h:
            self.down(0)
        return top


def eq(a, b):  # Aux::NumericTools::logically_equal
    return a == b if INF in (a, b) else abs(a - b) <= 1e-6 * max(abs(a), abs(b), 1.0)


def ge(a, b):  # Aux::NumericTools::ge(a, b, 1e-6)
    return a >= b - 1e-6


def port_update(n, directed, edges, dist, npaths, kind, batch, shortcut=True):
    """DynDijkstra::updateBatch; `edges` is the graph after the change, in insertion order."""
    out = {x: [] for x in range(n)}
    inn = {x: [] for x in range(n)}
    for u, v, w in edges:
        out[u].append((v, w))
        inn[v].append((u, w))
        if not directed:
            out[v].append((u, w))
            inn[u].append((v, w))
    color = ["white"] * n
    ud = [0.0] * n
    heap = Heap(ud)

    def queue(x, d):
        ud[x] = d
        if color[x] == "white":
            heap.push(x)
            color[x] = "gray"
        else:
            heap.update(x)

    for u, v, w in batch:
        if dist[u] == INF and dist[v] == INF:
            continue
        up, down = (u, v) if dist[u] < dist[v] else (v, u)
        if kind == "remove":
            if dist[down] != INF:
                queue(down, dist[down])
        elif dist[up] + w < dist[down]:
            queue(down, dist[up] + w)
        else:
            queue(down, dist[down])
    while heap.h:
        cur = heap.extract_top()
        if shortcut and color[cur] == "black" and eq(ud[cur], dist[cur]):
            old = npaths[cur]
            npaths[cur] = sum(npaths[z] for z, w in inn[cur] if eq(dist[cur], dist[z] + w))
            if old != npaths[cur]:
                for z, w in out[cur]:
                    if ge(dist[cur] + w, dist[z]):
                        queue(z, dist[cur] + w)
            continue
        k = ud[cur]
        con = min([dist[z] + w for z, w in inn[cur] if dist[z] != INF], default=INF)
        npaths[cur] = 0
        if eq(con, k):
            dist[cur] = k
            color[cur] = "black"
            npaths[cur] = sum(npaths[z] for z, w in inn[cur] if eq(dist[cur], dist[z] + w))
            for z, w in out[cur]:
                if dist[cur] == INF or ge(dist[z], k + w):
                    queue(z, k + w)
        else:
            if dist[cur] != INF:
                dist[cur] = INF
                for z, w in out[cur]:
                    if ge(dist[z], k + w):
                        queue(z, k + w)
            if con != INF:
                queue(cur, con)
    return dist


def show(d):
    return [int(x) if x < 1e300 else None for x in d]


def run_case(name, directed, n, source, edges, event):
    kind, arcs = event
    g = nk.Graph(n, weighted=True, directed=directed)
    for a, b, w in edges:
        g.addEdge(a, b, w)
    dyn = nk.distance.DynDijkstra(g, source)
    dyn.run()
    before = dyn.getDistances()
    paths = [int(dyn.numberOfPaths(x)) for x in range(n)]
    batch = []
    for u, v, w in arcs:
        if kind == "remove":
            g.removeEdge(u, v)
            batch.append(nk.dynamics.GraphEvent(T.EDGE_REMOVAL, u, v, 0.0))
        else:
            g.addEdge(u, v, w)
            batch.append(nk.dynamics.GraphEvent(T.EDGE_ADDITION, u, v, w))
    dyn.updateBatch(batch)
    ref = nk.distance.Dijkstra(g, source)
    ref.run()
    after = [e for e in edges if kind != "remove" or (e[0], e[1]) not in {(u, v) for u, v, _ in arcs}]
    if kind == "add":
        after += [(u, v, w) for u, v, w in arcs]
    print(f"case {name} | source {source}")
    print("  before                  ", show(before))
    print("  Dijkstra after          ", show(ref.getDistances()))
    print("  DynDijkstra after       ", show(dyn.getDistances()))
    print("  port of updateBatch     ", show(port_update(n, directed, after, list(before), list(paths), kind, arcs)))
    print("  port, shortcut disabled ", show(port_update(n, directed, after, list(before), list(paths), kind, arcs, False)))
    wrong = [x for x in range(n) if dyn.getDistances()[x] != ref.getDistances()[x]]
    print("  nodes with a wrong DynDijkstra distance:", wrong)
    return wrong


def main():
    print("networkit", nk.__version__)
    wrong = [run_case(*c) for c in CASES]
    return 1 if any(wrong) else 0


if __name__ == "__main__":
    sys.exit(main())
