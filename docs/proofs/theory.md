# Theory of OSPF-aware attack graphs with incremental updates

Draft of the theory part of the paper. Written on 29 November 2026 against the code in
`crates/ospfag/src` (files `model.rs`, `routing.rs`, `reach.rs`, `solver.rs`, `engine.rs` as they
stood at about 04:00 that day, including level C4). Where the report (`reports/Network attack path
analysis gaps v2.md`, Sections 5.2 and 5.4) and the code differ, the code is taken as the
definition and the difference is stated. Known results are cited and not claimed. Every gap is
listed in Section 8.

## 0. Overview

### 0.1 Results and their status

| ID | Short statement | Where | Status |
|---|---|---|---|
| S | The incremental SPF `routing::update` returns exactly `routing::compute` of the new network | Section 2 | Proved |
| R | The solver `commit` (the code's variant of Ramalingam and Reps' DynamicSWSF-FP) returns the unique fixed point; each fact changes value at most twice; explicit cost | Section 3 | Proved (self-contained proof for the code's variant) |
| R-exit | Leaving a stage (`end_stage`, then `undo`) restores stage σ0 although some facts that were held only by their floor are not re-marked | Section 3 | Proved |
| IC | Index completeness: a group whose result can change reads a changed key; this includes the early-exit re-route searches | Section 4 | Proved |
| N1a | The joined update equals full recomputation: permanent link changes, staged own-link lies, prefix lies, retreat stage, and rollback | Section 4 | Proved under A0 (no integer overflow) and A3 |
| N1b | Cost of the joined update, with every implementation term made explicit; the clean form O(T_SPF + C·L + ‖δ_AG‖(log‖δ_AG‖ + M)) | Section 4 | Proved for the code; the clean form holds for the code under stated simplifications (single-path forwarding, no re-route candidates, no stateful routers; Corollary 4.9) |
| N1c | Batch fallback: exact, and never more than a constant factor above a full recomputation (apart from sorting the affected groups) | Section 4 | Proved (Proposition 4.11) |
| T3-lex | Lexicographic costs (cost, steps) give a strictly superior system that refines the order of attacks; satisfies the s.w.s.f. condition | Section 5 | Proved; boundedness only in terms of the change of the lexicographic output; the code packs the pairs exactly (Remark 5.6) |
| N4 (one stage) | LB ≤ OPT ≤ UB ≤ TREE; each inequality can be strict | Section 6 | Proved; strictness examples checked by brute force |
| N4 (staged) | With the stage-separated pay-once optimum OPT_sep: LB ≤ OPT_sep ≤ UB_sep ≤ TREE. With the union optimum OPT_∪ (what the code's UB measures): OPT_∪ ≤ UB ≤ TREE, but LB ≤ OPT_∪ is false in general; for engine-built graphs LB ≤ OPT_∪ + ε·m·U | Section 6 | Proved; the code now reports UB_sep, so its assertion `lb <= ub` is a theorem (O3, closed) |
| N2a | LIE-PLAN is in NP, for every k (binary k included) | Section 7 | Proved |
| N2b | LIE-PLAN is NP-hard (reduction from Set Cover) | Section 7, `n2_gadget.md` | Proved; the gadget was run on the real binary for 5 instances |
| N2c | LIE-PLAN is solvable in M^k · poly time (XP) | Section 7 | Proved |
| N2d | LIE-PLAN parameterised by k is W[2]-hard (so W[1]-hard) and in W[P] | Section 7 | Proved, relying on the cited W[2]-completeness of Set Cover; exact W-class open |
| N2-C4 | Hardness persists with prefix lies and retreat | Section 7 | Proved (instances in which some element lies in no set are mapped to a fixed no-instance) |
| N3 | Minimum lie by one router's own costs: without stealth 0, 1 or impossible; with stealth a system of difference constraints, so deciding is polynomial and the fewest changed links is fixed-parameter tractable in deg(r) | Section 7.6 | Proved (Proposition 7.15); tested against brute force; NP-hardness of the fewest-links version with unbounded degree open |

### 0.2 Map from the task to the sections

1. Model definitions: Section 1. 2. N1: Section 4 (uses Sections 2 and 3). 3. N2: Section 7.
4. N4: Section 6. 5. T3 fix: Section 5. 6. Incremental SPF: Section 2.

### 0.3 Conventions

$\mathbb{N} = \{0, 1, 2, \dots\}$. $\infty$ is the code's `INF` (`i64::MAX`). For a finite set $X$
of rules, $w(X) = \sum_{r \in X} w_r$. "Fact" and "rule" are the OR and AND nodes of the attack
graph. Code references are given as `file::function`.

---

## 1. The model

### 1.1 Networks and routing states

**Definition 1.1 (network).** A network $N$ (code: `model::Network`) consists of:

1. A finite set $V$ of routers, $n = |V|$, indexed $0, \dots, n-1$ in the order of their ids. Each
   router $r$ has a set $\mathrm{MgmtFrom}(r)$ of zones, a flag $\mathrm{stateful}(r)$, and an
   optional weakness with success probability $p_r \in (0, 1]$. A router is *controllable* if it
   has a weakness.
2. A finite set $\mathcal{L}$ of links. A link $\ell$ joins two different routers $a(\ell)$ and
   $b(\ell)$; at most one link joins a pair (checked by the loader). It has two directed costs
   $c(a \to b), c(b \to a) \in \{1, \dots, 65535\}$, a flag $\mathrm{up}(\ell)$ and a set
   $\mathrm{Wd}(\ell) \subseteq \{a(\ell), b(\ell)\}$ of ends that withdrew it. The link is
   *usable* iff $\mathrm{up}(\ell)$ and $\mathrm{Wd}(\ell) = \emptyset$ (`Link::usable`).
3. Subnets. A subnet $s$ has a zone $z(s) \ne \mathrm{INFRA}$ and one attached router $\rho(s)$.
   The zone set is $Z = \{z(s)\} \cup \{\mathrm{INFRA}\}$.
4. Hosts. A host $h$ lies in subnet $\mathrm{sub}(h)$ and offers services from a fixed catalogue
   $\Sigma$; a service may carry a vulnerability with success probability $p$.
5. Deny rules $\mathrm{Deny} \subseteq V \times Z \times Z \times (\Sigma \cup \{\ast\})$. The rule
   $(u, z_1, z_2, \sigma)$ means: router $u$ drops traffic of service $\sigma$ from zone $z_1$ to
   zone $z_2$; $\ast$ means every service.
6. Sessions $i = (\mathrm{cl}_i, \mathrm{srv}_i, \sigma_i, \mathrm{cleartext}_i)$.
7. The attacker's start host $x_0$, a list of goal hosts, and the probabilities $p_{\mathrm{lie}},
   p_{\mathrm{reroute}}, p_{\mathrm{sniff}}, p_{\mathrm{login}}$ (defaults 0.95, 0.99, 0.7, 0.95).

**Step costs.** A step that succeeds with probability $p$ costs $c(p) = \mathrm{round}(10^6 \cdot
(-\ln p))$ units, ties rounded to even, and counts as one step; a bookkeeping step (foothold, use,
open management, reach, carries) costs 0 and counts as one step. Values are pairs (cost, steps),
compared lexicographically (Section 5). The code packs a pair as $K \cdot \mathrm{cost} +
\mathrm{steps}$ with $K = 2^{20}$: $w(p) = K c(p) + 1$ (`model::weight`, `model::STEP`) and
$\varepsilon = 1$ (`EPS`). We write $w_{\mathrm{lie}} = w(p_{\mathrm{lie}})$ and so on. All rule
weights are integers $\ge 1$. (The retired Python version used $\max(1, c(p))$ and charged
$\varepsilon = 1$ unit of cost; `model::set_legacy_costs` restores that rule to replay its saved
answers.)

**Definition 1.2 (routing graph).** $G(N)$ is the directed graph on $V$ that has, for every usable
link $\ell$, the arc $a \to b$ with cost $c(a \to b)$ and the arc $b \to a$ with cost $c(b \to a)$.
$\mathrm{Adj}(u)$ is the list of pairs $(v, c(u \to v))$ over the arcs leaving $u$, sorted by $v$
(`routing::adjacency`). A withdrawal by either end removes the link in both directions; this is
the two-way check of RFC 2328, Section 16.1. The model has point-to-point links and stub subnets
only; transit networks and Network-LSAs are not modelled (the report's $V_R$ is reduced to routers).

**Definition 1.3 (SPF state).** $d(u, t)$ is the least cost of a directed $u \to t$ path in
$G(N)$, or $\infty$. For $t \ne u$ with $d(u,t) < \infty$,
$$\mathrm{NH}(u, t) = \langle v : (v, c) \in \mathrm{Adj}(u),\ d(v, t) < \infty,\ c + d(v, t) = d(u, t) \rangle$$
in increasing order of $v$; otherwise $\mathrm{NH}(u,t)$ is empty (`routing::compute`). The routing
state is $\rho = (\mathrm{Adj}, d, \mathrm{NH})$ and $\mathrm{SPF}(N)$ denotes it. Under assumption A3
(all routers see one link-state database), $\mathrm{NH}(u,t)$ is exactly the set of first hops of
shortest $u \to t$ paths, that is, OSPF's equal-cost multipath set. Traffic for a subnet $s$ is
forwarded towards $\rho(s)$, since the cost of the stub link is a constant that does not change
the shortest paths.

**Lemma 1.4 (next-hop DAG).** Fix $t$ and let $H_t = \{(u, v) : v \in \mathrm{NH}(u, t)\}$. Then
$H_t$ is acyclic; every $u \ne t$ with $d(u, t) < \infty$ has a non-empty $\mathrm{NH}(u,t)$; and
every maximal walk in $H_t$ from such a $u$ ends at $t$.

*Proof.* Along an arc $(u,v)$ of $H_t$, $d(v,t) = d(u,t) - c(u \to v) \le d(u,t) - 1$. So $d(\cdot,
t)$ strictly decreases and no cycle exists. If $d(u,t) < \infty$ and $u \ne t$, the first arc
$(u, v)$ of a shortest $u \to t$ path satisfies $c(u \to v) + d(v,t) = d(u,t)$. A maximal walk
is finite and can stop only at a vertex with empty $\mathrm{NH}$, which is $t$. $\square$

### 1.2 Flows and traffic groups

Let the *level* be $\mathrm{lv} \in \{0, 1, 2\}$ (C0, C1, C2; C3 and C4 run on the C2 system,
Section 1.7). Let $\mathrm{Ctrl}_{\mathrm{lv}}$ be the set of controllable routers if
$\mathrm{lv} \ge 1$ and $\emptyset$ otherwise (`Analyzer::ctrl`).

**Endpoints** (`engine::build`): $\mathrm{Src} = \{\mathrm{Sn}(s) : s \text{ has a host}\} \cup
\{\mathrm{Rt}(r, z) : r \in \mathrm{Ctrl}_{\mathrm{lv}},\ z \in \mathrm{Zones}(r)\}$, where
$\mathrm{Zones}(r) = \{\mathrm{INFRA}\} \cup \{z(s) : \rho(s) = r\}$ are the zones of the addresses
$r$ can send from.

**Needed services.** $\mathrm{Need}(s_2)$ contains every vulnerable service of a host in $s_2$ and
the service of every cleartext session whose server is in $s_2$.

**Flows.** (i) $\mathrm{Svc}(ep, s_2, \sigma)$ for $ep \in \mathrm{Src}$ and $\sigma \in
\mathrm{Need}(s_2)$. (ii) $\mathrm{Mgmt}(ep, r)$ for $r \in \mathrm{Ctrl}_{\mathrm{lv}}$ and $ep \in
\mathrm{Src}$ not of the form $\mathrm{Rt}(r, \cdot)$. (iii) $\mathrm{Sess}(i)$ for every cleartext
session, if $\mathrm{lv} \ge 1$. The set of flows does not depend on routing.

**Definition 1.5 (service key).** $\mathrm{key}(\sigma) = \sigma$ if $\sigma = \mathrm{mgmt}$ or
$\sigma$ is named in some deny rule; otherwise $\mathrm{key}(\sigma) = \ast$ (`ReachCalc::svc_key`).

**Definition 1.6 (traffic group).** A group is a tuple
$g = (\mathrm{srcR}, s_g, z_s, \mathrm{mgmt}, \mathrm{local}, t_g, z_t, \sigma_g)$
(`reach::Group`). For a flow:

* source $\mathrm{Sn}(s)$ gives $(\mathrm{srcR}, s_g, z_s) = (\mathrm{false}, \rho(s), z(s))$, and
  source $\mathrm{Rt}(r, z)$ gives $(\mathrm{true}, r, z)$;
* destination subnet $s_2$ with service $\sigma$ gives $(\mathrm{mgmt}, \mathrm{local}, t_g, z_t,
  \sigma_g) = (\mathrm{false}, \mathrm{false}, \rho(s_2), z(s_2), \mathrm{key}(\sigma))$;
  destination $\mathrm{Mgmt}(r)$ gives $(\mathrm{true}, \mathrm{false}, r, \mathrm{INFRA},
  \mathrm{mgmt})$;
* session $i$ uses source $\mathrm{Sn}(\mathrm{sub}(\mathrm{cl}_i))$, destination
  $\mathrm{sub}(\mathrm{srv}_i)$ and service $\sigma_i$;
* $\mathrm{local} = \mathrm{true}$ only for the hijack groups of a prefix lie (Definition 1.19),
  where the destination router is the liar, who answers the traffic itself.

**Lemma 1.7 (groups are equivalence classes).** The evaluation of Definitions 1.8 to 1.10 depends
on a flow only through its group, the routing state and the static data (Deny, MgmtFrom, stateful
flags, controllable flags).

*Proof.* Every quantity in Definitions 1.8 to 1.10 is written in terms of these objects only. $\square$

This is the forwarding-equivalence-class compression of the report (Section 5.2), at the
granularity (source router and zone, destination router and zone, service key); a service that no
deny rule names is mapped to $\ast$ because only wildcard rules can match it.

### 1.3 Blocked sets and two-direction reach

**Definition 1.8 (blocked sets; `ReachCalc::ensure_blocked`).** For a group $g$ let

* $B_f(g) = \{u : (u, z_s, z_t, \sigma_g) \in \mathrm{Deny} \text{ or } (u, z_s, z_t, \ast) \in \mathrm{Deny}\}$;
* $B_r(g) = \{u : \neg\mathrm{stateful}(u) \text{ and } (u, z_t, z_s, \ast) \in \mathrm{Deny}\}$;
* $\mathrm{St}(g) = \{u : \mathrm{stateful}(u)\}$.

Then, in this order: if $\mathrm{mgmt}$, put $t_g$ in $B_f$ iff $z_s \notin \mathrm{MgmtFrom}(t_g)$,
and remove $t_g$ from $B_r$ and from $\mathrm{St}$; if $\mathrm{local}$, remove $t_g$ from $B_f$,
$B_r$ and $\mathrm{St}$; if $\mathrm{srcR}$, remove $s_g$ from $B_f$, $B_r$ and $\mathrm{St}$.

Replies are matched only by wildcard rules with the zones swapped (a reply is not traffic of the
service). A stateful router never drops a reply by rule, but drops a reply that did not see the
forward traffic (Definition 1.9).

**Definition 1.9 (searches and two-direction reach; `reach.rs`).** A search
$\mathrm{Search}(s, t, B, c)$ in routing state $\rho$, with an optional *free router* $c$, is the
breadth-first search of `ReachCalc::bfs`: if $s \in B$ it visits nothing and fails. Otherwise it
starts a FIFO queue at $s$. When it dequeues $u$: if $u = t$ it records success (and stops if early
exit is on); otherwise it *expands* $u$, enqueuing in list order every not yet visited $v \notin B$
of $\mathrm{succ}(u)$, where $\mathrm{succ}(u)$ is the neighbour list of $\mathrm{Adj}(u)$ if
$u = c$ and $\mathrm{NH}(u, t)$ otherwise. The target is never expanded. The result is the visited
set and a success flag. For a group $g$:

1. Forward: $F = $ visited set of $\mathrm{Search}(s_g, t_g, B_f, -)$; $\mathrm{fwd} = [t_g \in F]$.
2. On-path set: $O = \{u \in F : u \text{ reaches } t_g \text{ in } H_{t_g} \text{ restricted to } F\}$
   if $\mathrm{fwd}$, else $\emptyset$ (`ReachCalc::on_path`). It is the set of routers on some
   unblocked forward equal-cost path.
3. Return: $B'_r = B_r \cup \{u \in \mathrm{St} : u \notin O\}$; $R = $ visited set of
   $\mathrm{Search}(t_g, s_g, B'_r, -)$; $\mathrm{ret} = [s_g \in R]$.
4. $\mathrm{ok}(g) = \mathrm{fwd} \wedge \mathrm{ret}$ ("may-reach", assumptions A9 and A10).
5. $\mathrm{onpath}(g) = O$ if $\mathrm{ok}(g)$ and $g$ carries a session; otherwise empty.

The normal (non-free) searches are always exhaustive. The return search is run even when the
forward search fails.

**Definition 1.10 (local re-route, level C2; `ReachCalc::evaluate`).** If $\mathrm{lv} \ge 2$ and
$\neg\mathrm{ok}(g)$, for each candidate $c \in \mathrm{Cand}(g) = \{c \text{ controllable} : c \in
F \cup R\}$ in increasing order: run $F^c = \mathrm{Search}(s_g, t_g, B_f, c)$, with early exit iff
$\mathrm{St} = \emptyset$; if early exit is on and the forward search fails, $c$ fails; otherwise run
$\mathrm{Search}(t_g, s_g, B_r \cup \{u \in \mathrm{St} : u \notin F^c\}, c)$ with the same early-exit
flag. $c \in \mathrm{free\_ok}(g)$ iff both succeed. Otherwise $\mathrm{free\_ok}(g) = \emptyset$.

*Remarks.* (a) With a free router the stateful check uses the whole forward visited set $F^c$, not an
on-path set; this is more permissive and is taken as the definition. (b) If $c \notin F \cup R$, the
searches with free router $c$ never reach $c$ and coincide with the normal searches; so, when
$\mathrm{St} = \emptyset$, restricting candidates to $F \cup R$ loses nothing. With stateful routers
the restriction is part of the definition, because remark (a) could otherwise make a reply pass.

**Amendment (stateful routers, per connection; added after the real-router lab).** The lab
(`results/lab/model_bugs.md`) showed that steps 3 and 5 of Definition 1.9 and Remark (a) of
Definition 1.10 disagree with real stateful routers (Linux conntrack): a stateful router that sees
only the forward direction of a TCP connection drops it, and with equal-cost paths each connection
takes one forward and one return path, so the union $O$ is the wrong test. The code now uses this
rule whenever $\mathrm{St} \ne \emptyset$ (Definitions 1.9 and 1.10 are unchanged when
$\mathrm{St} = \emptyset$, and remain available as the legacy rule for replaying the retired Python
answers). Let $P_f$ be the simple forwarding paths from $s_g$ to $t_g$ (successors as in Definition
1.9, with the free router $c$ if any) and $P_r$ those from $t_g$ to $s_g$; for a path $p$ let
$\mathrm{st}(p) = p \cap \mathrm{St}$. A *connection* is a pair $(f, r) \in P_f \times P_r$; it
*works* if $f \cap B_f = \emptyset$, $r \cap B_r = \emptyset$ and $\mathrm{st}(f) = \mathrm{st}(r)$.
Then $\mathrm{fwd} = [\exists f \in P_f: f \cap B_f = \emptyset]$; $\mathrm{ok} = \mathrm{ret} =
[\text{some connection works}]$; $\mathrm{must} = \mathrm{ok}$, no dead end in either direction,
every path of $P_f$ and $P_r$ unblocked, and $\mathrm{st}$ equal on all of $P_f \cup P_r$;
$\mathrm{onpath} = \bigcup \{f : (f, r) \text{ works}\}$; and $c \in \mathrm{free\_ok}$ iff some
connection works with free router $c$, for controllable $c$ touched by the normal path listing
(as in Remark (b), a router not on any listed path prefix cannot change the result). `ReachCalc::
per_connection` computes this by listing $P_f$ and $P_r$; it records the key of every next-hop set
and link list it reads, so the index-completeness argument of Section 4.2 applies unchanged (the
listing reads the routing only through recorded keys). The listing is exponential in the worst
case (it stops with an error above $10^6$ paths); it is used only for groups in networks with
stateful routers. `tests/reach.rs` checks it against an independent brute force on 300 random
networks (127 with stateful routers, where it differs from the legacy rule in 24 reach, 74 must,
44 on-path and 25 re-route results), and `tests/stateful.rs` checks the two lab cases. The N2
gadget has no stateful routers, so Section 7 is unaffected.

**Stateful sets (the method the code now uses; the listing above is kept as the reference).** The
results above depend on the paths only through their stateful sets $\mathrm{st}(p)$. Write
$\Sigma(u)$ for the set of $\mathrm{st}$ values of the unblocked paths from $u$ to the destination
and $\Pi(u)$ for those of the unblocked prefixes from the source to $u$. Without a free router the
successor graph of each direction is acyclic (Lemma 1.4, and Lemma 1.27 with several areas), so
$\Sigma(u) = \{\mathrm{st}(\{u\}) \cup x : x \in \Sigma(v),\ v \text{ a successor}\}$ for unblocked
$u$ is a dynamic program over that DAG, and similarly for $\Pi$ in topological order. Then
$\mathrm{fwd} = [\Sigma_f(s_g) \ne \emptyset]$, $\mathrm{ok} = [M \ne \emptyset]$ with $M =
\Sigma_f(s_g) \cap \Sigma_r(t_g)$, $u \in \mathrm{onpath}$ iff $x \cup y \in M$ for some $x \in
\Pi_f(u)$, $y \in \Sigma_f(u)$, and must-reach uses the same recursion over every path (blocked or
not; two values are enough to decide whether all are equal). Each statement is the path-listing
definition rewritten over the sets, because a path's set is the union of its prefix's and its
suffix's sets. With a free router $c$, a simple path through $c$ is a prefix $P$ (a next-hop path
ending at $c$), a neighbour $v$ of $c$ and a suffix $S$ from $v$ that must avoid $P$ and $c$. $S$ can
meet $P$ only in $Z_v$, the routers that are both reachable from $v$ and on prefixes towards $c$,
and $P \cap Z_v$ is a tail of $P$; prefixes that avoid $Z_v$ are combined with all suffixes, and
the tails inside $Z_v$ are listed, each with the suffixes that avoid it. $Z_v$ is empty unless $c$
sends traffic back towards the source, so the cost is polynomial in the network and exponential only
in the number of stateful routers on the paths of one connection (at most $2^k$ sets) and in the
size of $Z_v$. Keys are recorded for every router reached (the same set the listing reads). If a
successor graph had a cycle (impossible for OSPF routes), the code falls back to the listing.
`tests/stateful_sets.rs` checks both methods against each other on about 19,000 groups of 400
dense random meshes with many stateful routers, every router a possible re-route point, and a
grid; a 20 x 20 grid (about $3.5 \cdot 10^{10}$ shortest paths per direction between its corners) is
evaluated in well under a second.

The *result* of evaluating $g$ in $\rho$ is
$\mathrm{Res}(g, \rho) = (\mathrm{fwd}, \mathrm{ret}, \mathrm{ok}, \mathrm{onpath}, \mathrm{free\_ok}, K(g, \rho))$,
with the key set of Definition 1.11. Its *signature* is
$\mathrm{Sig}(g, \rho) = (\mathrm{ok}, \mathrm{free\_ok}, \mathrm{onpath} \cap \mathrm{Ctrl}_{\mathrm{lv}})$.

### 1.4 Index keys

**Definition 1.11 (keys; `routing::key_nh`, `routing::key_adj`, `reach::Keys`).** The key space is
$\{\kappa_{\mathrm{nh}}(u, t) = u n + t\} \cup \{\kappa_{\mathrm{adj}}(u) = n^2 + u\}$. The value of
$\kappa_{\mathrm{nh}}(u,t)$ in $\rho$ is the ordered list $\mathrm{NH}(u, t)$; the value of
$\kappa_{\mathrm{adj}}(u)$ is the list $\mathrm{Adj}(u)$, costs included. The key set $K(g, \rho)$
contains one key for every expansion made while evaluating $g$ (all searches of Definitions 1.9 and
1.10): expanding $u$ towards target $t$ records $\kappa_{\mathrm{nh}}(u, t)$, or
$\kappa_{\mathrm{adj}}(u)$ if $u$ is the free router. These are the report's "(router, class)" keys
$(u, t)$ and $\mathrm{adj}(u)$.

$\mathrm{Diff}(\rho, \rho') = \{\kappa : \mathrm{val}_\rho(\kappa) \ne \mathrm{val}_{\rho'}(\kappa)\}$
(`routing::diff`). The *index* is $\mathrm{Idx}(\kappa) = \{g : \kappa \in K(g, \rho)\}$ for the
current routing state (`Analyzer::index`, maintained by `eval_group`).

### 1.5 The ground AND/OR rule system

**Facts** (`engine::Fact`): $\mathrm{Exec}(h)$, $\mathrm{Foot}(s)$, $\mathrm{Hit}(s, \sigma)$,
$\mathrm{Ctrl}(r)$, $\mathrm{Rhit}(r)$, $\mathrm{Cred}(h, \sigma)$, $\mathrm{Reach}(ep, dst,
\sigma)$, $\mathrm{Onpath}(r, i)$, $\mathrm{Lie}(r, \text{name})$. The *privileged* facts are
Exec, Ctrl and Cred (`Fact::is_privilege`); all others are *network* (non-privileged) facts. For an
endpoint, $\mathrm{Priv}(\mathrm{Sn}(s)) = \mathrm{Foot}(s)$ and $\mathrm{Priv}(\mathrm{Rt}(r,z)) =
\mathrm{Ctrl}(r)$.

**Definition 1.12 (ground rules; `engine::build`, `desired`).** A rule is a triple (head, body,
weight); bodies are sets (duplicates removed by `Analyzer::add`).

| Name | Rule | Weight | Exists |
|---|---|---|---|
| foothold | $\mathrm{Foot}(\mathrm{sub}(h)) \leftarrow \mathrm{Exec}(h)$ | $\varepsilon$ | every host |
| exploit | $\mathrm{Exec}(h) \leftarrow \mathrm{Hit}(\mathrm{sub}(h), \sigma)$ | $w(p_v)$ | each vulnerable service $\sigma$ of $h$ |
| use | $\mathrm{Hit}(s_2, \sigma) \leftarrow \mathrm{Priv}(ep), \mathrm{Reach}(ep, s_2, \sigma)$ | $\varepsilon$ | each Svc flow |
| login | $\mathrm{Exec}(\mathrm{srv}) \leftarrow \mathrm{Cred}(\mathrm{srv}, \sigma), \mathrm{Hit}(\mathrm{sub}(\mathrm{srv}), \sigma)$ | $w_{\mathrm{login}}$ | once per (server, service) of cleartext sessions |
| sniff | $\mathrm{Cred}(\mathrm{srv}_i, \sigma_i) \leftarrow \mathrm{Ctrl}(r), \mathrm{Onpath}(r, i)$ | $w_{\mathrm{sniff}}$ | lv ≥ 1, each cleartext session $i$, $r \in \mathrm{Ctrl}_{\mathrm{lv}}$ |
| take over | $\mathrm{Ctrl}(r) \leftarrow \mathrm{Rhit}(r)$ | $w(p_r)$ | lv ≥ 1, $r \in \mathrm{Ctrl}_{\mathrm{lv}}$ |
| open mgmt | $\mathrm{Rhit}(r) \leftarrow \mathrm{Priv}(ep), \mathrm{Reach}(ep, \mathrm{Mgmt}(r), \mathrm{mgmt})$ | $\varepsilon$ | lv ≥ 1, each Mgmt flow |
| reach | $\mathrm{Reach}_\varphi \leftarrow \emptyset$ | $\varepsilon$ | Svc or Mgmt flow $\varphi$ with $\mathrm{ok}(g_\varphi)$ |
| re-route | $\mathrm{Reach}_\varphi \leftarrow \mathrm{Ctrl}(c)$ | $w_{\mathrm{reroute}}$ | lv ≥ 2, $\neg\mathrm{ok}(g_\varphi)$, $c \in \mathrm{free\_ok}(g_\varphi)$ |
| carries | $\mathrm{Onpath}(r, i) \leftarrow \emptyset$ | $\varepsilon$ | $\mathrm{ok}(g_{\mathrm{Sess}(i)})$, $r \in \mathrm{onpath} \cap \mathrm{Ctrl}_{\mathrm{lv}}$ |

The *initial value* is $\mathrm{init}(\mathrm{Exec}(x_0)) = 0$ and $\infty$ for every other fact.
The first seven rows are the *static rules*; they do not depend on routing. The last three rows are
the *network rules*; for a flow $\varphi$ they form the set $\mathrm{Desired}(\varphi, \rho)$, a
function of $\mathrm{Sig}(g_\varphi, \rho)$ only (`Analyzer::desired`). The rule system of a
routing state is $\mathcal{R}(\rho) = \text{static} \cup \bigcup_\varphi \mathrm{Desired}(\varphi,
\rho)$.

**Observation 1.13 (rule shapes).** (a) Every rule with a privileged head (exploit, login, sniff,
take over) is static. (b) Every rule with a non-privileged head either has a privileged body element
only (foothold, re-route, and the lie rule of Definition 1.18), or an empty body (reach, carries), or
is a use or open-mgmt rule (weight $\varepsilon$), or is a network rule of a lie stage with the lie
fact in its body (Definition 1.18). (c) Hence a rule that occurs in the rule systems of two different
stages, has a non-privileged head and has a non-privileged body element, is a use or open-mgmt rule,
of weight $\varepsilon$.

*Proof of (c).* Lie-gated rules and lie rules exist only in the stage of their lie, so a rule
common to two stages is static or an ungated network rule; among these, the shapes with a
non-privileged head and a non-privileged body element are exactly use and open-mgmt. $\square$

### 1.6 Cost semantics

**Definition 1.14 (semantics).** The domain is $D = \mathbb{N} \cup \{\infty\}$. For a rule $r$ and
a valuation $x : \text{Facts} \to D$,
$$e^{\mathrm{sum}}_r(x) = w_r + \sum_{b \in \mathrm{body}(r)} x_b, \qquad e^{\max}_r(x) = w_r + \max_{b \in \mathrm{body}(r)} x_b \ (\max \emptyset = 0),$$
both $\infty$ if some $x_b = \infty$ (`DynamicSolver::eval_rule`). With constant *floors*
$\varphi : \text{Facts} \to D$ (Definition 1.18; $\varphi \equiv \infty$ outside stages),
$$\mathrm{rhs}_x(f) = \min\big(\mathrm{init}(f),\ \varphi(f),\ \min_{r : \mathrm{head}(r) = f} e_r(x)\big).$$
A *fixed point* is a valuation with $x = \mathrm{rhs}_x$. Floors behave exactly like initial values,
so below we fold them into init when convenient.

**Assumption A0 (no overflow).** No finite value reaches $2^{63} - 1$. (Sum values of derivation
trees can in principle grow exponentially with the depth of the system; in practice they are below
$10^9$.)

**Lemma 1.15 (unique fixed point, derivation trees).** For either semantics and any initial values
in $D$:

1. there is at most one fixed point;
2. the valuation $x^\ast(f) = \min_T \mathrm{val}(T)$ over finite derivation trees $T$ of $f$ is a
   fixed point, where a derivation tree has init leaves (value $\mathrm{init}$) and rule nodes whose
   children derive the body facts, $\mathrm{val}^{\mathrm{sum}}(T)$ is the sum of all rule weights
   in $T$ (with multiplicity) plus the init values of its leaves, and $\mathrm{val}^{\max}(T)$ is the
   largest, over root-to-leaf paths, of the rule weights on the path plus the init value at the leaf.

*Proof.* (1) Let $x \ne y$ be fixed points and let $m = \min\{\min(x_f, y_f) : x_f \ne y_f\}$,
attained at $f$ with, say, $x_f = m < y_f$. If $x_f = \mathrm{init}(f)$ then $y_f \le
\mathrm{init}(f) = m$, a contradiction. Otherwise $x_f = e_r(x)$ for a rule $r$ with head $f$. Since
$w_r \ge 1$ and all values are $\ge 0$, every body fact has $x_b < x_f = m$. If $x_b \ne y_b$
then $\min(x_b, y_b) < m$, against the choice of $m$; so $x_b = y_b$ for every body fact and
$y_f \le e_r(y) = e_r(x) = m$, a contradiction.

(2) The minimum over trees exists because the value set is well ordered. ($x^\ast \ge
\mathrm{rhs}_{x^\ast}$.) Let $T$ be an optimal tree for $f$. If $T$ is a leaf, $x^\ast(f) =
\mathrm{init}(f) \ge \mathrm{rhs}_{x^\ast}(f)$. If its root is a rule node $r$ with subtrees $T_b$,
then $\mathrm{val}(T) = e_r(\mathrm{val}(T_b))_b \ge e_r(x^\ast) \ge \mathrm{rhs}_{x^\ast}(f)$, by
monotonicity and $\mathrm{val}(T_b) \ge x^\ast(b)$. ($x^\ast \le \mathrm{rhs}_{x^\ast}$.) The minimum
in $\mathrm{rhs}_{x^\ast}(f)$ is attained by init (a one-leaf tree) or by a rule $r$; joining optimal
trees of the body facts under $r$ gives a tree of value $e_r(x^\ast)$. $\square$

Knuth's generalisation of Dijkstra's algorithm (Knuth 1977) computes $x^\ast$ for superior
functions; both $e^{\mathrm{sum}}$ and $e^{\max}$ are superior. The implementation `solver::knuth`
pushes each fact and rule a bounded number of times, so it runs in
$O(\|\mathcal{R}\| + |\mathcal{R}| \log |\mathcal{R}|)$ with $\|\mathcal{R}\| = \sum_r (1 +
|\mathrm{body}(r)|)$ (our count for the code; we do not restate Knuth's own bound).

We write $\mathrm{TREE}(g) = x^{\mathrm{sum}}(\mathrm{Exec}(g))$ and $\mathrm{LB}(g) =
x^{\max}(\mathrm{Exec}(g))$.

### 1.7 Capability levels

**Definition 1.16 (levels; `engine::ladder_opts`).**

* **C0, C1, C2:** the system $\mathcal{R}(\mathrm{SPF}(N))$ at $\mathrm{lv} = 0, 1, 2$ (stage σ0).
  C0 has no router facts; C1 adds router take-over, router endpoints and sniffing; C2 adds re-routes.
* **C3:** the best, over σ0 at C2 and over every own-link lie (menu items M1 to M4 below) of every
  router $r$ with $x^0(\mathrm{Ctrl}(r)) < \infty$, of the stage-σ1 result (Definition 1.18).
* **C4:** the best of C3 and, for every own-link lie and every prefix lie (M5), of the σ1 result and
  the retreat-stage σ0' result (Definition 1.20).
* **F1:** C1 with one usable link failed. This is not staged: the network is in the failed state
  from the start (`whatif_links`).

"Best" is the lexicographically smallest pair (UB, LB) (`engine::better`). The first level of a goal
is the lowest of C0 to C4 with a result.

### 1.8 Lie menu, stages, prefix lie, retreat

**Definition 1.17 (lie menu; `Analyzer::lie_menu`, `prefix_menu`).** For a controllable router $r$
in network $N$ and every usable link $\ell$ at $r$, with $r$'s own cost $c_r(\ell)$:

* M1: set $c_r(\ell) := 1$ (offered if $c_r(\ell) \ne 1$);
* M2: set $c_r(\ell) := 65535$ (offered if $c_r(\ell) \ne 65535$);
* M3: withdraw $\ell$ ($\mathrm{Wd}(\ell) := \mathrm{Wd}(\ell) \cup \{r\}$);
* M4: set $c_r(\ell) := 1$ for every usable $\ell$ at $r$ with $c_r(\ell) \ne 1$ (offered if there
  are at least two such links);
* M5 (C4 only): advertise the two /25 halves of a subnet $s$ with $\rho(s) \ne r$ (prefix lie).

So $|\mathrm{Menu}(r)| \le 3 \deg(r) + 1$ own-link lies, plus at most one prefix lie per subnet.

**Definition 1.18 (stage σ1 of an own-link lie).** Let $x^0$ be the σ0 fixed point (per semantics)
and let $\lambda$ be a lie by $r$ with $x^0(\mathrm{Ctrl}(r)) < \infty$. Let $N_1 = N \oplus \lambda$,
$\rho_0 = \mathrm{SPF}(N)$, $\rho_1 = \mathrm{SPF}(N_1)$, and $L_\lambda = \mathrm{Lie}(r,
\text{name})$. The σ1 rule system is
$$\mathcal{R}_1 = \text{static} \cup \{L_\lambda \leftarrow \mathrm{Ctrl}(r),\ w_{\mathrm{lie}}\} \cup \bigcup_\varphi \Big( \big(\mathrm{Desired}(\varphi,\rho_1) \cap \mathrm{Desired}(\varphi,\rho_0)\big) \cup \{ b + L_\lambda : b \in \mathrm{Desired}(\varphi,\rho_1) \setminus \mathrm{Desired}(\varphi,\rho_0)\} \Big),$$
where $b + L_\lambda$ adds $L_\lambda$ to the body (`refresh_flow` with a lie). The floors are
$\varphi(f) = x^0(f)$ for privileged $f$ and $\infty$ otherwise (`DynamicSolver::floor`). The σ1
values $x^1$ are the unique fixed point (Lemma 1.15). Network facts are recomputed; privileges
carry with their σ0 costs (A5). Equivalently, $x^1$ is Knuth's least solution of $\mathcal{R}_1$
with initial values $\min(\mathrm{init}, x^0)$ on privileged facts (`engine::staged_full_values`).

**Definition 1.19 (prefix lie, C4; `Analyzer::desired_hijack`).** A prefix lie by $r$ on subnet $s$
does not change $\rho$. Flows are re-derived as follows; a flow not listed keeps its normal rules.

* $\mathrm{Svc}(ep, s, \cdot)$ whose source router reaches $r$: no rules (the real hosts of $s$ are
  cut off).
* A Svc or Mgmt flow whose source lies in $s$ ($\mathrm{Sn}(s)$, or $\mathrm{Rt}(\rho(s), z(s))$ when
  $s$ is the only subnet of that zone on $\rho(s)$) and whose destination router reaches $r$: no
  rules (the replies go to the liar).
* $\mathrm{Sess}(i)$ with client in $s$ and server router reaching $r$: no rules.
* $\mathrm{Sess}(i)$ with server in $s$ and client router reaching $r$: evaluate the group
  $(\mathrm{false}, \rho(\mathrm{sub}(\mathrm{cl}_i)), z(\mathrm{sub}(\mathrm{cl}_i)), \mathrm{false},
  \mathrm{true}, r, z(s), \mathrm{key}(\sigma_i))$, which ends at the liar with no filter at $r$; if
  ok, add $\mathrm{Onpath}(x, i) \leftarrow \emptyset$ for every controlled $x$ on its forward path
  (this includes $r$).

The σ1 system is then built as in Definition 1.18, with these desired sets in place of
$\mathrm{Desired}(\varphi, \rho_1)$ (`staged_full_prefix`).

**Definition 1.20 (lie then retreat, σ0').** After a lie (own-link or prefix), the attacker stops
lying. The σ0' system is $\mathcal{R}_2 = \mathcal{R}(\rho_0)$ (σ0 routing and rules) with initial
values $\min(\mathrm{init}, x^1)$ on privileged facts (`retreat_full_values`). The code sets these
initial values only for the privileged facts with $x^1(f) < x^0(f)$ (`stage_improvements`); this is
equivalent, because $x^0$ is already the fixed point for the others. The C4 result of the lie is
the better of its σ1 and σ0' results.

### 1.9 Assumptions

A0 (no overflow) is new. A1 holds by construction: link costs are in $\{1,\dots,65535\}$ (loader
check), step weights are $\ge 1$ (`weight`), and `add_rule` asserts $w > 0$. A2 (single area) is
lifted by Section 1.10 (several areas, no virtual links); A3 (one consistent LSDB per area) is built
into Definitions 1.3 and 1.26. A4 (monotone privileges within a scenario) is
the fixed-point semantics. A5 is Definition 1.18 (floors) and Definition 1.20. A6 (small $k$): the
engine uses $k = 1$; Section 7 explains why. A7 (independence) is needed only to read $-\ln p$ sums
as probabilities and is not used in any proof. A8 (known topology) is implicit. A9 (may-reach) and
A10 (both directions) are Definition 1.9; the must-reach check (`ReachCalc::must`) is used only for
lab predictions and never in the attack graph.

### 1.10 Several OSPF areas

**Definition 1.26 (areas, targets, routes).** Every link $\ell$ has an area $A(\ell)$ (default 0, the
backbone) and every subnet $s$ an area $A(s)$ (default: the lowest area of its router's links). The
areas of a router $u$, $\mathcal{A}(u)$, are those of its links (up or not) and subnets ($\{0\}$ if
none). A router with $|\mathcal{A}(u)| > 1$ is an *area border router* (ABR); the loader rejects an
ABR that is not in area 0 (that would need a virtual link). A *target* is a pair $(d, a)$ with $a \in
\mathcal{A}(d)$: the addresses of router $d$ in area $a$. A subnet's target is $(\rho(s), A(s))$; a
router's own addresses (management, router-sourced traffic, prefix lies) are its *home* target
$(d, \min \mathcal{A}(d))$. $G_a$ is the routing graph of the usable links of area $a$ and $d_a$ its
shortest-path distance (infinite unless both ends are in $a$). For a router $u$ and target $t = (d,
x)$, $u \ne d$ (RFC 2328, Sections 16.1 and 16.2, without virtual links and transit areas):

1. *intra-area*: if $x \in \mathcal{A}(u)$ and $d_x(u, d) < \infty$, the route has cost $d_x(u, d)$
   and next hops $\mathrm{NH}_x(u, d)$ (Definition 1.3 in $G_x$), whatever any other route costs;
2. an ABR $b$ *advertises* $t$ into each of its areas other than the area its route is associated
   with: its intra-area route (associated with $x$), or else its inter-area route of step 3
   (associated with the backbone), the latter only into non-backbone areas;
3. *ABR, inter-area*: otherwise, if $u$ is an ABR, the route uses backbone advertisements only:
   cost $\min_b d_0(u, b) + d_x(b, d)$ over ABRs $b \ne u$ with an intra-area route to $t$ ($x \ne 0$);
4. *other routers*: otherwise $u$ is in one area $a$, and the cost is $\min_b d_a(u, b) +
   \mathrm{cost}(b, t)$ over the ABRs $b \ne u$ of area $a$ that advertise $t$ into $a$;
5. equal costs merge: $\mathrm{NH}(u, t)$ is the union of $\mathrm{NH}_a(u, b)$ over the minimising
   ABRs $b$ (in step 3, $a = 0$).

A single-area network has exactly one target per router, and the definition is Definition 1.3.

**Lemma 1.27 (next-hop graph with areas).** For every target $t$ the graph $\{(u, v) : v \in
\mathrm{NH}(u, t)\}$ is acyclic.

*Proof.* Split the routers that have a route to $t$ into three phases. *Intra* routers route by
step 1. *Backbone* routers are the ABRs routing by step 3 and the routers of area 0 only routing by
step 4. *Area* routers are the remaining ones: routers of one area $a \ne 0$ routing by step 4.
(i) A next hop of an intra router lies on a shortest path inside $x$ to $d$, so it is intra, and
$d_x(\cdot, d)$ strictly falls (Lemma 1.4). (ii) A backbone router's next hops are in $G_0$, so each is
intra or a backbone router; and every backbone router minimises $d_0(\cdot, b) + d_x(b, d)$ over the
same set of ABRs $b$ (those with an intra-area route, which are exactly what is advertised into the
backbone, since inter-area routes are not), so along a next hop this cost strictly falls, as in
Lemma 1.4. (iii) An area router $u$ of area $a$ routing through ABR $b$ has next hops $v$ in area
$a$: if $v$ is an area router, $b$ is also a candidate of $v$, so $\mathrm{cost}(v, t) \le d_a(v, b) +
\mathrm{cost}(b, t) = \mathrm{cost}(u, t) - c(u \to v)$; otherwise $v$ is an ABR of $a$, hence intra or
backbone. So a walk moves through the phases only in the order area, backbone, intra, and inside
each phase a cost strictly falls. No cycle exists. $\square$

*How the rest of the model uses it.* A traffic group carries the target of its destination
($\mathrm{dt}$) and of its source address ($\mathrm{st}$, the return direction); Definitions 1.9 and
1.10 and the stateful rule follow $\mathrm{NH}(\cdot, \mathrm{dt})$ forwards and $\mathrm{NH}(\cdot,
\mathrm{st})$ backwards and stop at the router of the target. Index keys are per (router, target).
A prefix lie puts the more-specific prefixes in the liar's home area; by longest-prefix match every
router with a route to that target sends the victim's traffic to the liar. The incremental update
recomputes, per area, the distance rows of the sources a changed link can affect (Lemma 2.2 in
$G_a$), then the route-table rows from the area distances, and replaces only rows that differ;
`tests/areas.rs` compares it with a full computation after every change, and the full computation
with an independent implementation written from RFC 2328 (link-state databases, summary-LSAs,
Floyd-Warshall) on 400 random multi-area networks. The real-router lab compares it with FRRouting
and BIRD (Section 8, G5).

---

## 2. Correctness of the incremental SPF (`routing::update`)

Let $N$ and $N'$ be two networks with the same routers, $G = G(N)$, $G' = G(N')$, with costs $c$ and
$c'$ ($\infty$ for a missing arc). The code computes the changed arcs
$\Delta = \{(u, v, c(u \to v), c'(u \to v)) : c(u \to v) \ne c'(u \to v)\}$ by merging the sorted
lists $\mathrm{Adj}(u)$ and $\mathrm{Adj}'(u)$; since at most one link joins a pair, an arc is
determined by its ends. For a source $s$ write $d = d(s, \cdot)$ and $d' = d'(s, \cdot)$.

**Definition 2.1 (flagged source).** Source $s$ is *flagged* if some $(u, v, c, c') \in \Delta$ has
$d(u) < \infty$ and either

* (increase or removal) $c < \infty$, $c' > c$ and $d(u) + c = d(v)$; or
* (decrease or insertion) $c' < \infty$, $c' < c$ and ($d(v) = \infty$ or $d(u) + c' < d(v)$).

**Theorem 2.2 (unflagged rows do not change).** If $s$ is not flagged then $d' = d$.

*Proof.* (i) $d$ is a feasible potential for $G'$: for every arc $(u,v)$ of $G'$, $d(v) \le d(u) +
c'(u \to v)$. For an unchanged arc this is the triangle inequality in $G$. For an arc with $c' > c$:
$d(u) + c' > d(u) + c \ge d(v)$. For an arc with $c' < c$: if $d(u) = \infty$ there is nothing to
show; otherwise the arc does not satisfy the second clause, so $d(v) \le d(u) + c'$. Summing along
any $s \to v$ walk in $G'$ and using $d(s) = 0$ gives $d(v) \le$ its cost, hence $d \le d'$.

(ii) Let $d(v) < \infty$ and let $P$ be a shortest $s \to v$ path in $G$. Every arc $(x, y)$ of $P$ is
*tight*: $d(x) + c(x \to y) = d(y)$. A tight arc is unchanged: if $c' > c$ it would satisfy the
first clause; if $c' < c$ then $d(x) + c' < d(y)$ and it would satisfy the second. So $P$ is a path
of $G'$ with the same cost and $d'(v) \le d(v)$. If $d(v) = \infty$, (i) gives $d'(v) = \infty$.
$\square$

The filter is sound but not exact: a flagged row may still be unchanged (for instance when the
removed tight arc has an equal-cost alternative). The code therefore re-runs Dijkstra on $G'$ for
every flagged source and marks the row as changed only if it differs (`row_changed`).

**Theorem 2.3 (where next hops can change).** $\mathrm{NH}'(u, \cdot) = \mathrm{NH}(u, \cdot)$
whenever $\mathrm{Adj}'(u) = \mathrm{Adj}(u)$, $d'(u, \cdot) = d(u, \cdot)$ and $d'(v, \cdot) = d(v,
\cdot)$ for every neighbour $v$ in $\mathrm{Adj}(u)$.

*Proof.* By Definition 1.3, $\mathrm{NH}(u, t)$ is computed from $\mathrm{Adj}(u)$ (neighbours,
costs and order), $d(u, t)$ and $d(v, t)$ for the neighbours $v$. All of these are equal in the
two states. $\square$

**Corollary 2.4 (S).** `routing::update(old, N')` equals `routing::compute(N')` field by field
(adjacency, distance table, next-hop arrays).

*Proof.* Distance rows of unflagged sources are the old rows, which are correct by Theorem 2.2;
flagged rows are recomputed by Dijkstra on $G'$ (correct for positive costs). Next hops are rebuilt
for every $u$ with a changed adjacency, a changed own row, or a changed row at an old or new
neighbour (`rebuild`), and copied otherwise; by Theorem 2.3 the copies are correct, and the rebuilt
entries are computed by the same formula as `compute`. $\square$

The environment variable `OSPFAG_CHECK_SPF` makes the engine assert this equality after every
update.

**Proposition 2.5 (cost).** Let $m = |\text{arcs}|$, $a$ the number of flagged sources and $U$ the
set of rebuilt routers. `update` takes
$$T_{\mathrm{upd}} = O\big(m \log m + n |\Delta| + a (n + m) \log n + n^2 + |\mathrm{NH}| + n \textstyle\sum_{u \in U} \deg(u)\big),$$
where $|\mathrm{NH}|$ is the total length of the next-hop table: rebuilding the adjacency lists
($m \log m$), the flag test ($n|\Delta|$), Dijkstra with a binary heap and lazy deletion per flagged
source ($(n + m) \log n$), copying the $n^2$ offsets and the unchanged lists, and rebuilding $n$ entries
for each $u \in U$. `routing::diff` scans the whole table: $T_{\mathrm{diff}} = O(n^2 +
|\mathrm{NH}|)$. We write $T_{\mathrm{SPF}} = T_{\mathrm{upd}} + T_{\mathrm{diff}}$.

*Remarks.* (a) The $n^2 + |\mathrm{NH}|$ terms come from the flat array representation and the full
diff; they are not bounded by the size of the change. Since only rows $u \in U$ can change
(Theorem 2.3), the diff could be restricted to $U$, which would make it
$O(\sum_{u \in U} (n + |\mathrm{NH}(u, \cdot)|))$. (b) The code does not use a dynamic shortest-path
tree (Ramalingam and Reps 1996a for positive lengths; Narváez et al. 2000); a flagged source pays a
full Dijkstra run.

*Implementation note (after this section was written).* Remark (a) is now done in the code:
`routing::update_in_place` keeps one next-hop row per router, replaces in place only the distance
rows of the $a$ flagged sources whose row changed and the next-hop rows of $u \in U$, compares only
those rows, and records the replaced rows for `routing::undo`. Its cost is
$$O\big(m \log m + n |\Delta| + n + m + a (n + m) \log n + \textstyle\sum_{u \in U} n (1 + \deg(u))\big),$$
with no $n^2$ or $|\mathrm{NH}|$ term; the engine uses it, and the undo log holds only the replaced
rows. Theorem 2.3 is unchanged (the same entries are computed by the same formula), and
`crates/ospfag/tests/routing.rs` checks after every change of a long random sequence that the result
equals `compute`, that the reported keys equal the full `diff`, and that `undo` restores the
previous state exactly.

---

## 3. The incremental solver (`solver::DynamicSolver::commit`)

The algorithm is Ramalingam and Reps' DynamicSWSF-FP (Ramalingam and Reps 1996a) in a form with
lazy heap deletion, a "raise to $\infty$ then reconsider" step for underconsistent facts, and
right-hand sides recomputed from scratch. We prove the properties we need for exactly this variant,
so that no step depends on matching the code to the paper's pseudo-code.

**The algorithm.** State: valuation $v$, rules, initial values, constant floors (Definition 1.14),
a key array $\mathrm{key} : \text{Facts} \to D \cup \{\bot\}$, a binary heap $H$ of pairs $(k, f)$
ordered by $k$ (ties by insertion counter), and the pending list $P$.

* $\mathrm{consider}(f)$: $r := \mathrm{rhs}_v(f)$. If $r \ne v(f)$: $k := \min(r, v(f))$; if
  $\mathrm{key}(f) \ne k$, set $\mathrm{key}(f) := k$ and push $(k, f)$. Else set
  $\mathrm{key}(f) := \bot$.
* $\mathrm{commit}$: call $\mathrm{consider}(f)$ for $f \in P$. While $H$ is not empty: pop the
  minimum $(k, f)$; if $\mathrm{key}(f) \ne k$, skip (stale entry). Set $\mathrm{key}(f) := \bot$,
  $r := \mathrm{rhs}_v(f)$. If $r = v(f)$, continue. If $r < v(f)$, set $v(f) := r$ (lower).
  Otherwise set $v(f) := \infty$ and call $\mathrm{consider}(f)$ (raise). Then call
  $\mathrm{consider}(\mathrm{head}(\rho))$ for every rule $\rho$ with $f \in \mathrm{body}(\rho)$.

A fact is *consistent* if $\mathrm{rhs}_v(f) = v(f)$. An entry $(k, f) \in H$ is *live* if
$\mathrm{key}(f) = k$. Let $v^\ast$ be the unique fixed point of the current system (Lemma 1.15).

**Precondition (Pre).** At entry, $\mathrm{key} \equiv \bot$ and every inconsistent fact is in $P$.
(Each `add_rule`, `remove_rule` and `set_init` puts the head or the fact in $P$; a commit ends with
all keys reset.)

**Invariant (I).** For every fact $f$: if $f$ is inconsistent then $\mathrm{key}(f) =
\min(\mathrm{rhs}_v(f), v(f))$ and $(\mathrm{key}(f), f)$ is a live entry; if $f$ is consistent then
$\mathrm{key}(f) = \bot$.

**Lemma 3.1.** Under (Pre), (I) holds after the initial considers and after every iteration.

*Proof.* After the initial loop every pending fact has an exact key or is consistent with key
$\bot$; non-pending facts are consistent with key $\bot$ by (Pre). In an iteration that changes
$v(f)$, the right-hand sides that can change are those of heads of rules with $f$ in the body, and
all of them are reconsidered. After a lowering $v(f) = \mathrm{rhs}_v(f)$, so $f$ is consistent
with key $\bot$ (if $f$ is in the body of its own rule it is also reconsidered, with the same
outcome). After a raise, $f$ is reconsidered. A stale pop changes nothing. $\square$

**Lemma 3.2 (keys never decrease).** If a live entry $(k, f)$ is popped, every live key after the
iteration is $\ge k$.

*Proof.* Before the iteration all live keys are $\ge k$ (heap order). Only reconsidered facts get
new keys. For a rule $\rho$ with $f \in \mathrm{body}(\rho)$, $e_\rho(x) \ge w_\rho + x_f$ for both
semantics (values are $\ge 0$).

*Lowering* ($v(f) := k$). Every rule containing $f$ now has value $\ge w_\rho + k > k$. Let $h$ be a
reconsidered head. If $h$ was inconsistent, its old key $\min(\mathrm{rhs}(h), v(h))$ was $\ge k$, so
both were $\ge k$, and the new key $\min(\mathrm{rhs}'(h), v(h)) \ge \min(\mathrm{rhs}(h), w_\rho +
k, v(h)) \ge k$. If $h$ was consistent and $v(h) < k$, the rules attaining $\mathrm{rhs}(h) = v(h)$ do
not contain $f$ (those that do are $> k$), so $h$ stays consistent. If $h$ was consistent with $v(h)
\ge k$, the new key is $\ge \min(v(h), k) \ge k$.

*Raise* ($v(f) = k < \mathrm{rhs}(f)$, then $v(f) := \infty$). Right-hand sides can only grow. If a
reconsidered $h$ was inconsistent, both $\mathrm{rhs}(h)$ and $v(h)$ were $\ge k$ and remain so. If
$h$ was consistent with $v(h) < k$, the rules attaining $v(h)$ do not contain $f$ (those that do were
$\ge w_\rho + k > k$), so $h$ stays consistent. If $h$ was consistent with $v(h) \ge k$, its new key is
$\ge \min(\mathrm{rhs}(h), v(h)) = v(h) \ge k$. The new key of $f$ is $\mathrm{rhs}'(f) \ge
\mathrm{rhs}(f) > k$. $\square$

**Lemma 3.3 (correct below the key).** In any state satisfying (I) in which every live key is $\ge
k$, every fact $b$ with $\min(v(b), v^\ast(b)) < k$ has $v(b) = v^\ast(b)$.

*Proof.* Suppose not, and choose an incorrect $b$ with $\mu = \min(v(b), v^\ast(b)) < k$ minimal.

*Case $v(b) < v^\ast(b)$.* Then $v(b) < k$, so $b$ is consistent (an inconsistent $b$ would have a
live key $\le v(b) < k$). Thus $v(b) = \mathrm{rhs}_v(b)$. If attained by init, $v^\ast(b) \le
\mathrm{init}(b) = v(b)$, a contradiction. If attained by a rule $\rho$, its body facts have $v(c) <
v(b) = \mu$; if all were correct, $v^\ast(b) \le e_\rho(v^\ast) = e_\rho(v) = v(b)$, a
contradiction; so some body fact is incorrect with $\min(v(c), v^\ast(c)) < \mu$, against minimality.

*Case $v^\ast(b) < v(b)$.* Then $\mu = v^\ast(b) < k$. If $v^\ast(b) = \mathrm{init}(b)$, then
$\mathrm{rhs}_v(b) \le v^\ast(b) < v(b)$, so $b$ is inconsistent with live key $\le v^\ast(b) < k$, a
contradiction. Otherwise $v^\ast(b) = e_\rho(v^\ast)$ for a rule whose body facts have $v^\ast(c) <
\mu$. If all are correct, $\mathrm{rhs}_v(b) \le v^\ast(b) < v(b)$ and the same contradiction
follows; otherwise an incorrect body fact has $\min(v(c), v^\ast(c)) < \mu$. $\square$

**Theorem 3.4 (R: correctness of commit).** Under (Pre), commit terminates with $v = v^\ast$. Every
fact changes value at most twice: at most one raise, followed by at most one lowering, and a
lowering sets the final value. A fact changes only if its start value differs from $v^\ast$. The
result does not depend on how ties between equal keys are broken.

*Proof.* (a) *Lowering is final.* Let a live $(k, f)$ be popped and lowered: $v(f) := k =
\mathrm{rhs}_v(f)$. The right-hand side is attained by init or by a rule whose body facts have
values $< k$; by Lemma 3.3 these are correct, so $v^\ast(f) \le k$. If $v^\ast(f) < k$, Lemma 3.3
would make $f$ correct, but $v(f) > k$ before the lowering; so $v^\ast(f) = k$. By Lemma 3.2 and
induction, the sequence of popped live keys is non-decreasing. If $f$ were popped again and changed,
its key $\min(\mathrm{rhs}(f), k)$ would be $\ge k$, hence equal to $k$ with $\mathrm{rhs}(f) > k$
(it is inconsistent). But at that moment every live key is $\ge k$, and the init value or rule that
attains $v^\ast(f) = k$ has its body facts below $k$, correct by Lemma 3.3, so $\mathrm{rhs}(f) \le
k$. Hence $f$ never changes again.

(b) *A raise is justified.* If a live $(k, f)$ is popped with $\mathrm{rhs}(f) > v(f) = k$, then
$v^\ast(f) > k$: if $v^\ast(f) < k$, Lemma 3.3 gives $v(f) = v^\ast(f)$; if $v^\ast(f) = k$, the
support of $v^\ast(f)$ lies below $k$ and is correct, so $\mathrm{rhs}(f) \le k$. By (a) the fact
was not lowered before, so its start value was $k < v^\ast(f)$. After the raise $v(f) = \infty$, which
cannot be raised again.

(c) *Termination.* Each fact changes at most twice; each change causes at most
$1 + |\mathrm{by\_body}(f)|$ considers; each consider pushes at most one entry; each entry is popped
once.

(d) *Result.* At termination $H$ is empty, so by (I) every fact is consistent; $v$ is a fixed point
and equals $v^\ast$ by Lemma 1.15. No step used the order among equal keys. $\square$

**Proposition 3.5 (cost of commit).** Let $\mathrm{Ch}$ be the set of facts whose value differs
before and after the commit, $\mathrm{in}(h) = 1 + \sum_{\mathrm{head}(r) = h} |\mathrm{body}(r)|$
(the cost of one right-hand side), $M = \max_h \mathrm{in}(h)$, and
$$\|\delta_{\mathrm{AG}}\| = |P| + \sum_{f \in \mathrm{Ch}} \big(1 + |\mathrm{by\_head}(f)| + |\mathrm{by\_body}(f)|\big).$$
Then commit runs in $O(\|\delta_{\mathrm{AG}}\| (\log \|\delta_{\mathrm{AG}}\| + M))$.

*Proof.* By Theorem 3.4 only facts in $\mathrm{Ch}$ change, each at most twice. The considers are:
$|P|$ initial ones, one per raise, and one per (change of $f$, rule in $\mathrm{by\_body}(f)$). Each
costs $O(M)$ for the right-hand side plus $O(\log Q)$ for a push, where the number of pushes $Q$ is
at most the number of considers, $O(\|\delta_{\mathrm{AG}}\|)$. Each pop costs $O(\log Q)$ plus, if
live, one right-hand side. $\square$

The code's statistic `delta` is the sum over $\mathrm{Ch}$ in this formula (without $|P|$).
Ramalingam and Reps (1996a) give a bound of the form $O(\|\delta\|(\log\|\delta\| + M))$ for their
algorithm, with $M$ defined in their paper; we do not claim their bound and use the one above,
proved for the code (which recomputes right-hand sides from scratch).

### 3.1 Stages: floors, entry and exit

Within a stage the code adds, for privileged facts, the floor $\varphi(f) =$ the value of $f$ when
`begin_stage` was called. `floor` returns the stored old value once $f$ has changed (`snap`, filled
by `set` before the first change), and the current value before that; both equal the value at stage
start, so the floor is constant during the stage.

**Lemma 3.6 (stage entry).** `begin_stage` on a fixed point creates no inconsistent fact.

*Proof.* For privileged $f$, $\mathrm{rhs}'(f) = \min(\mathrm{rhs}(f), v(f)) = v(f)$. $\square$

So the σ1 commit (after the lie rule and the network rule changes, whose heads are pending) meets
(Pre) and, by Theorem 3.4, computes $x^1$ of Definition 1.18 (or 1.19).

**Lemma 3.7 (R-exit: leaving a stage).** Let $v^1$ be the σ1 fixed point with floors $x^0$ on
privileged facts. `end_stage` removes all floors and puts in $P$ every privileged fact that changed
during the stage; then `undo` restores the σ0 rules, putting the head of every re-added or removed
rule in $P$; then commit runs. The result is $x^0$.

*Proof.* Let $S_0$ be the σ0 system. Let $\mathcal{H}$ be the set of facts that are inconsistent in
$S_0$ at $v^1$ but are not in $P$. A fact in $\mathcal{H}$ is not the head of a changed rule, so its
rules in $S_0$ and in σ1 coincide. A non-privileged such fact has no floor, so it is consistent in
$S_0$ because it was consistent in σ1. A privileged such fact did not change during the stage, so
$v^1(f) = x^0(f)$, and $\mathrm{rhs}^{S_0}_{v^1}(f) \ge \min(\mathrm{rhs}^{S_0}_{v^1}(f), x^0(f)) =
v^1(f)$, with inequality because it is inconsistent. So every $f \in \mathcal{H}$ is privileged, has
its final value $v^1(f) = x^0(f)$, and is underconsistent. Such facts break (Pre).

Let $S^{\mathcal{H}}$ be $S_0$ with constant floors $x^0(f)$ for $f \in \mathcal{H}$. Then $x^0$ is
a fixed point of $S^{\mathcal{H}}$, hence its unique one, and (Pre) holds for $S^{\mathcal{H}}$ at
$v^1$ with pending list $P$, since the facts of $\mathcal{H}$ are consistent there. By Theorem 3.4
the run on $S^{\mathcal{H}}$ ends at $x^0$ and never changes a fact of $\mathcal{H}$ (their start
values are final). Let that run break ties as the code's run does.

We show by induction over the iterations that the code's run on $S_0$ makes the same value changes.
The two runs compute the same right-hand sides except for $f \in \mathcal{H}$, where
$\mathrm{rhs}^{S^{\mathcal{H}}}(f) = \min(\mathrm{rhs}^{S_0}(f), x^0(f))$. When $\mathrm{rhs}^{S_0}(f)
\le x^0(f)$ both runs act identically. When $\mathrm{rhs}^{S_0}(f) > x^0(f)$, the $S^{\mathcal{H}}$ run
treats $f$ as consistent while the code holds an extra live entry $(x^0(f), f)$. Suppose the code
pops such an extra entry with key $k = x^0(f)$. Then all live keys of the $S^{\mathcal{H}}$ run are
$\ge k$, so by Lemma 3.3 applied to that run (fixed point $x^0$) every fact $b$ with
$\min(v(b), x^0(b)) < k$ is correct. The value $x^0(f) = k$ is attained in $S_0$ by init or by a
rule whose body facts have $x^0$-values $< k$; they are correct, so $\mathrm{rhs}^{S_0}(f) \le k$.
If it were $< k$, $f$ would be inconsistent in the $S^{\mathcal{H}}$ run with a key $< k$, which
contradicts the choice of $k$. So $\mathrm{rhs}^{S_0}(f) = k = v(f)$ and the code skips the entry
without a change. Hence the runs make identical changes and the code ends at $x^0$. $\square$

**Corollary 3.8 (rollback).** After `whatif_links` and after `run_scenario` (with or without
retreat), the analyzer state (finite values, live rules with their ids, initial values, routing,
group results, index, flow rule maps) equals the state before. This is what the `check_undo`
assertions test.

*Proof.* `undo` replays the log in reverse and restores every non-solver structure exactly; rule
ids are restored, and new ids are never reused (`next_rid` only grows). The solver: for
`whatif_links` the final commit meets (Pre), since only heads of restored rules are inconsistent;
for `run_scenario` apply Lemma 3.7. The retreat stage sets initial values (pending) and commits,
then resets them (pending) and commits; both commits meet (Pre). $\square$

---

## 4. N1: the coupling bound

### 4.1 The joined update

`Analyzer::apply_link_changes(changes, lie)` performs:

* J1: apply the link changes, $N' = N \oplus \Delta$;
* J2: $\rho' = \mathrm{update}(\rho, N')$ (Section 2);
* J3: $\Delta_K = \mathrm{Diff}(\rho, \rho')$;
* J4: $A = \bigcup_{\kappa \in \Delta_K} \mathrm{Idx}(\kappa)$, sorted by a fixed group rank;
* J5: for $g \in A$: re-evaluate, $\mathrm{Res}'(g) = \mathrm{Res}(g, \rho')$, and update the index
  entries of $g$ if its key set changed; if $\mathrm{Sig}$ changed, refresh every flow of $g$:
  remove the rules no longer desired, add the newly desired ones (with the lie fact in the body if
  a lie is active);
* J6: commit both solvers.

**Definition 4.1 (engine invariant E).** (E1) $\rho = \mathrm{SPF}(N)$. (E2) The stored result of
every group equals $\mathrm{Res}(g, \rho)$. (E3) $\mathrm{Idx}(\kappa) = \{g : \kappa \in K(g,
\rho)\}$ for every key (empty entries ignored). (E4) For every flow $\varphi$, the stored bases of
its rules are $\mathrm{Desired}(\varphi, \rho)$. (E5) The solver values are the fixed point of the
current rule system.

`Analyzer::new` establishes (E): it computes SPF, evaluates every group, inserts all keys, builds
every flow's desired rules and commits (Theorem 3.4).

### 4.2 Index completeness

**Lemma 4.2 (determinacy).** Let $\rho, \rho'$ be routing states and $g$ a group. If
$\mathrm{val}_\rho(\kappa) = \mathrm{val}_{\rho'}(\kappa)$ for every $\kappa \in K(g, \rho)$, then
$\mathrm{Res}(g, \rho') = \mathrm{Res}(g, \rho)$, including $K(g, \rho') = K(g, \rho)$.

*Proof.* View the evaluation (`ReachCalc::evaluate` with `need_must = false`, as in
`evaluate_group`) as a deterministic procedure that reads the routing state only through key
values: a search reads $\mathrm{NH}(u, t)$ when it expands $u$ in normal mode and the neighbour list
of $\mathrm{Adj}(u)$ when $u$ is the free router; `on_path` reads $\mathrm{NH}(u, t_g)$ only for $u \in F
\setminus \{t_g\}$, and every such $u$ was expanded, because normal searches are exhaustive. Every
other input (the group, Deny, MgmtFrom, stateful and controllable flags) is routing-independent; the
candidate set $\mathrm{Cand}(g)$ is a function of $F$ and $R$, which are produced by recorded reads,
and is scanned in increasing index order; all lists are read in a fixed order (sorted next hops,
sorted adjacency, FIFO queue). By induction on the number of steps, the executions on $\rho$ and on $\rho'$ are in the
same state after each step, since every value read by the $\rho$-execution is, by hypothesis, the
same in $\rho'$. They therefore make the same reads, record the same keys and return the same
result. $\square$

**Lemma 4.3 (IC: index completeness).** If $\mathrm{Res}(g, \rho') \ne \mathrm{Res}(g, \rho)$, then
$K(g, \rho) \cap \mathrm{Diff}(\rho, \rho') \ne \emptyset$; under (E3), $g \in A$.

*Proof.* Contrapositive of Lemma 4.2; by (E3) a key of $K(g, \rho)$ in $\Delta_K$ has $g$ in its
index entry. $\square$

**Early exit (why recording only the explored part is complete).** The re-route searches stop as
soon as the target is dequeued when $\mathrm{St}(g) = \emptyset$, so keys of vertices left in the
queue, and of vertices never discovered, are not recorded. Lemma 4.2 covers this case because it is
about the execution actually performed: the decision to stop depends only on the dequeued vertices,
which were discovered through recorded keys. If those keys keep their values, the new execution
discovers the same vertices in the same order and stops at the same step. Semantically: (i) a
successful search has found a path whose vertices were all expanded, so its recorded keys certify
the path, and the path survives any change elsewhere; (ii) a failed search was exhaustive, so its
visited set is closed under the successor lists of its recorded keys, and that closed set (which
excludes the target) survives as well. Early exit is not used when $\mathrm{St}(g) \ne \emptyset$,
because the return check needs the full forward set $F^c$; the normal searches never stop early,
because $F$ and $R$ define the candidate set.

**Lemma 4.4 (precision).** $g \in A$ only if the last evaluation of $g$ expanded a router $u$ whose
$\mathrm{NH}(u, \cdot)$ towards the search target, or whose adjacency list when $u$ was the free
router, changed.

*Proof.* By (E3), $g \in \mathrm{Idx}(\kappa)$ iff $\kappa \in K(g, \rho)$. $\square$

So a group is re-walked only when the part of the forwarding structure its searches traversed has
changed. Two kinds of false positives remain: the change may not affect the result, and an
adjacency key changes on a cost-only change although the free search reads only neighbours. A
refinement would key free routers on their neighbour lists only.

### 4.3 Correctness (N1a)

**Lemma 4.5.** $\mathrm{Desired}(\varphi, \rho)$ depends on $\rho$ only through
$\mathrm{Sig}(g_\varphi, \rho)$, and J5 refreshes exactly the flows of groups whose signature
changed.

*Proof.* `desired` reads $\mathrm{ok}$, $\mathrm{onpath}$ filtered by $\mathrm{Ctrl}_{\mathrm{lv}}$
(sessions), and $\mathrm{free\_ok}$ (Svc and Mgmt, when $\mathrm{lv} \ge 2$ and not ok). The test
in J5 compares exactly these three components. $\square$

**Theorem 4.6 (N1a: the joined update equals full recomputation).**

1. *Permanent change* (`apply_permanent`, `lie = None`). If (E) holds for $N$, it holds after J1 to
   J6 for $N'$. In particular every fact value of both semantics equals the value computed by
   `Analyzer::new(N')`, identifying facts by their canonical names (`canon`) and ignoring facts of
   value $\infty$.
2. *Own-link lie* (`run_scenario` with `Action::Links`). After J1 to J6, (E1) to (E3) hold for $N_1$,
   the flow rules are those of Definition 1.18, and the solver values are $x^1$, the result of
   `staged_full_values`.
3. *Prefix lie* (`apply_hijack`). The solver values are those of Definition 1.19, the result of
   `staged_full_prefix`.
4. *Retreat.* The σ0' values equal `retreat_full_values`.
5. *Rollback.* After the scenario the state of (E) for $N$ is restored (Corollary 3.8).

*Proof.* (1) (E1) by Corollary 2.4. (E2): groups in $A$ are re-evaluated; for $g \notin A$ no key
of $K(g, \rho)$ is in $\Delta_K$ (else $g \in A$ by E3), so by Lemma 4.2 its result is unchanged.
(E3): entries of re-evaluated groups are updated; for $g \notin A$, $K(g, \rho') = K(g, \rho)$ by
Lemma 4.2. (E4) by Lemma 4.5. (E5): before J6 the values were the fixed point of the old system
(E5), and the only changed rules are those added or removed in J5, whose heads are pending; so (Pre)
holds and Theorem 3.4 gives the fixed point of the new system. `Analyzer::new(N')` has the same
flows, the same static rules and, by (E2) and (E4), the same network rules (ids differ), hence the
same unique fixed point (Lemma 1.15).

(2) Lemma 3.6 shows the stage starts consistent. The same argument gives (E1) to (E3). For a
refreshed flow, rules in $\mathrm{Desired}(\varphi, \rho_0) \cap \mathrm{Desired}(\varphi, \rho_1)$
are kept without the lie fact, rules in $\mathrm{Desired}(\varphi, \rho_1) \setminus
\mathrm{Desired}(\varphi, \rho_0)$ are added with it, and the rest are removed. A flow that is not
refreshed has $\mathrm{Desired}(\varphi, \rho_1) = \mathrm{Desired}(\varphi, \rho_0)$ by Lemmas 4.3
and 4.5, so all its rules are kept. This is $\mathcal{R}_1$; together with the lie rule and the
floors of Section 3.1, Theorem 3.4 gives $x^1$. `staged_full_values` builds the same rule set (it
adds the lie fact exactly to the bases not present in the σ0 flow rules) and runs Knuth's
algorithm with initial values $\min(\mathrm{init}, x^0)$; floors and initial values define the same
right-hand sides, so the unique fixed points agree.

(3) `apply_hijack` re-derives every flow whose hijack rule applies (it scans all flows) and leaves
the others; the routing state, groups and index are untouched. The rest is as in (2).

(4) The retreat commit meets (Pre) (Corollary 3.8) and computes the fixed point of $\mathcal{R}_2$
with the initial values of Definition 1.20.

(5) Corollary 3.8. $\square$

*Remark 4.7 (what "equals" covers).* LB and TREE are values and are exactly equal. UB depends on the
witness trees, which `witness` builds by choosing the smallest rule id that attains a value; rule
ids differ between an incremental state and a fresh build, so when several derivations tie, UB may
differ (both are valid upper bounds, Section 6).

### 4.4 Cost (N1b)

**Definitions.** $C = \sum_{\kappa \in \Delta_K} |\mathrm{Idx}(\kappa)|$, the number of
(changed key, group) incidences. Each incidence is a pair (router $u$, group $g$) such that $g$'s
last evaluation consulted a list of $u$ (next hops towards $t_g$, next hops towards $s_g$, or the
adjacency list) that has changed; a pair $(u, g)$ gives at most three incidences, so $C$ is, up to a
factor 3, the number of (router, group) pairs whose consulted next-hop set changed. $|A| \le C$.
$W(g)$ is the time to re-evaluate $g$ in $\rho'$ and update its index entries. $\Phi_\Delta$ is the
number of refreshed flows, $\kappa_{\max}$ the largest number of network rules of one flow
($\le |\mathrm{Ctrl}_{\mathrm{lv}}| + 1$), and $R_\delta$ the cost of the rule additions and
removals (below).

**Theorem 4.8 (N1b).** The joined update J1 to J6 takes
$$O\Big(T_{\mathrm{SPF}} + C + |A| \log |A| + \sum_{g \in A} W(g) + \Phi_\Delta \kappa_{\max}^2 + R_\delta + \|\delta_{\mathrm{AG}}\| (\log \|\delta_{\mathrm{AG}}\| + M)\Big)$$
for each of the two solvers, with $T_{\mathrm{SPF}}$ from Proposition 2.5 and the last term from
Proposition 3.5. In the code:

* $W(g) = O\big((q_g + D_g + 1)(n + E_g) + |K_g| \log |K_g|\big)$, where $q_g = |\mathrm{Cand}(g)|$
  (zero unless $\mathrm{lv} \ge 2$ and $\neg\mathrm{ok}$), $D_g$ is the depth of the explored
  next-hop DAG (at most the hop length $L$ of a shortest path), $E_g$ is the largest number of
  visited vertices plus scanned successors of one search, and $|K_g|$ the number of keys. The $n$
  terms come from allocating one visited array of size $n$ per search, the $O(n)$ candidate loop
  and the `on_path` passes over all $n$ routers (at most $D_g + 1$ passes); the logarithm comes from
  sorting the key list.
* $\sum_{g \in A} W(g) \le |A| \cdot W_{\max} \le C \cdot W_{\max}$. This is the report's
  "$C \cdot L$" term: re-walked groups times the cost of one walk.
* $R_\delta = O\big(\sum_{\text{removed } r} (|\mathrm{by\_head}(\mathrm{head}(r))| + \sum_{x \in
  \mathrm{body}(r)} |\mathrm{by\_body}(x)|) + \sum_{\text{added } r} |\mathrm{body}(r)|\big)$, because
  `remove_from` searches the index lists linearly.

*Proof.* J1 is $O(|\Delta|)$. J2 and J3 cost $T_{\mathrm{SPF}}$. J4 reads $C$ index entries and sorts
$A$. J5 evaluates each $g \in A$ (cost $W(g)$, the terms listed above follow from the code of
Definitions 1.9 and 1.10), updates its index entries ($O(|K_{\mathrm{old}}| + |K_{\mathrm{new}}|)$
hash operations, included in $W$), and refreshes the flows of changed groups; matching wanted and
existing rules costs $O(\kappa_{\max}^2)$ per flow, and each addition or removal costs as in
$R_\delta$. J6 is Proposition 3.5, with every head of an added or removed rule in $P$. $\square$

**Corollary 4.9 (the clean form).** Assume (i) single-path forwarding ($|\mathrm{NH}(u,t)| \le 1$),
(ii) no re-route candidates are evaluated (level $\le 1$, or every re-walked group is ok), and (iii) no
stateful routers. Then $W(g) = O(L)$, plus $O(L \log L)$ to sort the on-path list of a group that
carries a session, and the joined update costs
$$O\big(T_{\mathrm{SPF}} + C \cdot L + \Phi_\Delta \kappa_{\max}^2 + R_\delta + \|\delta_{\mathrm{AG}}\| (\log \|\delta_{\mathrm{AG}}\| + M)\big).$$
With ECMP fan-out at most $\Delta_{\mathrm{ECMP}}$, $L$ is replaced by the size of the explored
next-hop DAG, at most $\min(n, \sum_{j \le L} \Delta_{\mathrm{ECMP}}^j)$; with re-route candidates,
by $(1 + q_g)$ times that.

*Implementation (iv), now in the code.* An earlier version of this corollary also needed three
implementation changes; all three are in the code (`reach::ReachCalc::evaluate`, the common case
without stateful routers): the forward and return searches use stamped visited arrays that are
reused across evaluations (`bfs_fast`), so no array of size $n$ is allocated or cleared; the on-path
set is computed by one memoized depth-first pass over the visited routers (`on_path_fast`: each
router is finished once and each next-hop list scanned once), instead of repeated passes over all
$n$ routers; and the keys of a group are kept in discovery order, and an old and a new key list are
compared as sets with a marker table (`ReachCalc::same_key_set`, used by `eval_group`) instead of
being sorted. The answers are unchanged: `tests/reach.rs`, `tests/golden.rs` and every engine test
pass on the new path.

*Proof.* Under (i) and (iii) the forward and return searches each visit at most $L + 1$ routers and
scan at most $L$ successor lists of length 1, so $E_g = O(L)$ and $|K_g| = O(L)$; (ii) removes the
candidate searches; the implementation (iv) removes the $n$ and logarithmic terms, except the sort
of the on-path list, $O(L \log L)$, for a group that carries a session. $\square$

*Remark 4.10.* The bound is "pays only for real change" in the sense of Lemma 4.4. The routing term
$T_{\mathrm{SPF}}$ is discussed in G2 (Section 8). The prefix-lie path (`apply_hijack`) does not use
the index: it examines every flow once (with an $O(\text{subnets})$ check for router sources) and
evaluates one hijack group per affected session.

**Proposition 4.11 (batch fallback; `Analyzer::set_fallback`).** Fix a threshold $\theta \ge 0$. After
J1 to J3 (the change applied, routing updated, the affected set $A$ found), if the update is not part
of a lie stage (no lie fact, no active prefix lie, no open solver stage) and $|A| > \theta |G|$, where
$G$ is the set of traffic groups, the code builds the changed network from scratch (`build_new`)
instead of J4 to J6, and logs the old analyzer whole (`Log::Replaced`). Then:

1. *(exactness)* Both branches give exactly the values of a full recomputation: the incremental
   branch by N1a, the fallback branch because it is one. Undo restores the previous state exactly:
   the logged analyzer is put back, then the routing and link entries logged before it are undone.
2. *(cost of the fallback branch)* It costs $O(T_{\mathrm{SPF}} + C + |A| \log |A|) + T_{\mathrm{build}}$,
   where $T_{\mathrm{build}}$ is the time of a full build of the changed network. Each term before the
   decision is at most a constant times a part of that build: every flagged source pays at most one
   Dijkstra run (the dynamic update of a row is bounded by a run from scratch), and the full build
   runs one from every router; the flag test is $O(n |\Delta|)$ with $|\Delta| \le 2m$; $C$ is at most
   the size of the index, whose keys are recorded once per group by the evaluations of the build;
   and $|A| \log |A| \le |G| \log |G|$. So the fallback branch costs
   $O(T_{\mathrm{build}} + |G| \log |G|)$: never more than a constant factor above a full
   recomputation, apart from sorting the affected groups.
3. *(when the incremental branch runs)* It runs only when $|A| \le \theta |G|$, so its re-check term
   $\sum_{g \in A} W(g)$ covers at most a share $\theta$ of the groups.

*Proof.* (1) and (3) are immediate from the code path. (2) The work before the decision is J1 (one
assignment per change), J2 ($T_{\mathrm{SPF}}$; Proposition 2.5 with the implementation note: per
flagged source a dynamic update whose heap holds at most the $n$ routers, and the adjacency rebuild
$O(m \log m)$, both also paid by a full build), J3 (one index lookup per changed key, $C$ in all, and
sorting $A$). Each index entry of a key was inserted by an evaluation of the build or of a later
re-check that left it there, and a group's evaluation records each of its keys once, so $C$ is at
most the total number of keys of all groups, which a full build also records. $\square$

The fallback is off by default because a rebuild renumbers facts and rules, which callers that keep
ids across changes (the Differential Dataflow baseline) cannot follow. The threshold $\theta$ is
chosen from the measured crossover (`ospfag-exp crossover`, `results/crossover/`); with
`theta` = 0 every link change outside a lie rebuilds, which `tests/engine.rs`
(`batch_fallback_equals_full_recomputation`) uses to test the fallback path against fresh builds
with what-ifs, permanent changes, configuration changes and lies.

---

### 4.5 Configuration changes (vulnerabilities, deny rules, management sources, weaknesses)

`Analyzer::apply_config` changes the network's configuration without touching routing. The values
of a fresh build are the least fixpoint of its live ground rules with the attacker's fact at 0, and
that fixpoint does not depend on rule ids, fact ids or the order of rules. So it is enough that,
after the change, the live rules (as triples of canonical head, canonical body and weight) are the
same multiset as those of a fresh build of the changed network.

**Rules that do not depend on reach.** A fresh build has one exploit rule
$\mathrm{exec}(h) \leftarrow \mathrm{hit}(s, v)$ per vulnerable service $v$ of host $h$ in subnet
$s$, one take-over rule per controlled router, one "use" rule
$\mathrm{hit}(s, v) \leftarrow \mathrm{priv}(e), \mathrm{reach}(e, s, v)$ per service flow, and the
session rules (unchanged by configuration changes). A vulnerability change removes the old exploit
rule of $(h, v)$ and adds the new one; a weakness change replaces the take-over rule. Service flows
of $(s, v)$ exist in a fresh build exactly when $s$ needs $v$ (a vulnerable host or a cleartext login
server of $v$ in $s$). The incremental engine keeps a flow of $(s, v)$ active, with its use rule,
exactly when $s$ needs $v$; a flow made earlier and no longer needed is switched off, and an
inactive flow has no rules (`desired` returns nothing for it).

**Rules that depend on reach.** The flow rules of an active flow are $\mathrm{Desired}(\varphi)$,
which depends only on the result of its group (Lemma 4.5). Routing does not change, so by Lemma 4.2
a group's result can change only if one of its other inputs changes: its blocked sets, which are
functions of the filter tables. The engine recomputes the tables from the network (so they equal a
fresh build's) and re-evaluates:

* for a deny rule on zones $(z_1, z_2)$: every group whose zone pair is $(z_1, z_2)$ or
  $(z_2, z_1)$. The forward blocked set of a group with zones $(s_z, d_z)$ reads deny entries with
  zones $(s_z, d_z)$ only, and its reply blocked set entries with $(d_z, s_z)$ only, so no other
  group's blocked sets change;
* for a management source $(r, z)$: every management group towards $r$ from zone $z$, the only
  groups that read $\mathrm{MgmtFrom}(r)$ for $z$.

**Service keys.** Flows of a service with no deny rule share the groups of service key $\ast$, whose
blocked sets ignore service-specific entries. When a service $v$ gets its first deny rule, its key
becomes $v$, and the engine moves its flows into groups of key $v$ (evaluating those groups). When
$v$ loses its last deny rule, its flows may stay in groups of key $v$: with no entry naming $v$,
such a group reads exactly the entries a key-$\ast$ group reads, so its result is the same.

Every re-evaluated group whose signature changed has its flows refreshed, and so do the moved
flows; every other group keeps a result equal to a fresh evaluation. Hence the live rules equal a
fresh build's, and every fact value (under both cost rules) equals a fresh build's. Every step is
logged, so `whatif_config` undoes it exactly (the state hash is checked). Adding a weakness to a
router, or removing one, changes the set of controlled routers and with it the traffic sources;
that is not handled in place. This is checked by `crates/ospfag/tests/config.rs` (each of six
deliberate bugs in the update fails it) and by the stress run, where 30% of the random events are
configuration changes.

## 5. T3: lexicographic costs

Ramalingam and Reps (1996b) prove that single-source reachability is unbounded for locally
persistent dynamic algorithms, measured by $\|\delta\|$. Reachability is the special case of
shortest paths in which every arc has length 0 (a vertex is reachable iff its distance is 0), so
shortest paths with zero-length arcs, and MulVAL-style graphs whose logical steps cost 0, are
unbounded in that model as well.

**Definition 5.1 (lexicographic costs).** $\hat D = (\mathbb{N} \times \mathbb{N}) \cup \{\infty\}$,
ordered lexicographically, with componentwise addition and $\infty$ absorbing. A rule of true cost
$w_r \ge 0$ (zero allowed) gets $\hat w_r = (w_r, 1)$; init values become $(\mathrm{init}, 0)$. Sum
semantics: $\hat e_r(x) = \hat w_r + \sum_b x_b$. Max semantics: $\hat e_r(x) = \hat w_r +
\max_{\mathrm{lex}} \{x_b\}$ (with $\max \emptyset = (0,0)$).

**Lemma 5.2.** $(\hat D, +, \le_{\mathrm{lex}})$ is a totally ordered commutative monoid with
identity $(0,0)$, order-compatible and cancellative ($a < b \Rightarrow a + c < b + c$ for finite
$c$), all values are $\ge (0,0)$, and every rule weight satisfies $\hat w_r \ge (0, 1) > (0, 0)$.

*Proof.* Lexicographic order on $\mathbb{N}^2$ is total and compatible with componentwise addition;
$(w_r, 1) >_{\mathrm{lex}} (0,0)$ because the second component is 1 when $w_r = 0$. $\square$

**Proposition 5.3 (the s.w.s.f. condition).** Ramalingam and Reps call $g : \hat D^k \to \hat D$
*weakly superior* if it is non-decreasing in every argument and $g(x_1, \dots, x_k) < x_i$ implies
$g(x_1, \dots, x_i, \dots, x_k) = g(x_1, \dots, \infty, \dots, x_k)$; *strict* (s.w.s.f.) if the same
holds with $\le$ in place of $<$. (We restate the definition as we use it; the exact wording should
be checked against Ramalingam and Reps 1996a, Section 2, before submission.) Every $\hat e_r$ and
every right-hand side $\widehat{\mathrm{rhs}}(f) = \min(\hat{\mathrm{init}}(f), \min_r \hat e_r)$ is
an s.w.s.f.

*Proof.* Monotonicity: lexicographic addition and $\max_{\mathrm{lex}}$ are monotone, and so is
$\min$. Strictness of $\hat e_r$: for a body argument $x_b$, $\hat e_r(x) \ge \hat w_r + x_b >
x_b$ (Lemma 5.2, other arguments $\ge (0,0)$), so the premise $\hat e_r(x) \le x_b$ never holds.
For $\widehat{\mathrm{rhs}}$: if $\widehat{\mathrm{rhs}}(x) \le x_i$, every term that depends on $x_i$
is $> x_i \ge \widehat{\mathrm{rhs}}(x)$, so the minimum is attained by a term that does not depend on
$x_i$; raising $x_i$ to $\infty$ changes only terms that were already larger, so the minimum is
unchanged. $\square$

**Theorem 5.4 (order preservation).** Lemma 1.15 and all results of Section 3 hold over $\hat D$
(their proofs use only Lemma 5.2 and $\hat w_r > (0,0)$). Let $\hat x$ be the unique fixed point.
Then, also when some true costs are 0:

1. the first component of $\hat x(f)$ is the minimum true cost of a derivation tree of $f$ (sum
   semantics), or the minimum true critical-chain cost (max semantics);
2. the second component is the least number of rule nodes (sum, counted with multiplicity) among the
   trees of minimum true cost; for max it is the number of rules on the lexicographically largest
   root-to-leaf chain, minimised among trees of minimum true chain cost;
3. for two derivation trees $T, T'$: true$(T)$ < true$(T')$ implies
   $\widehat{\mathrm{val}}(T) < \widehat{\mathrm{val}}(T')$. So the lexicographic order refines the
   order of attacks by true cost and never reverses it.

*Proof.* By Lemma 1.15 over $\hat D$, $\hat x(f) = \min_{\mathrm{lex}}$ over finite derivation trees
of $\widehat{\mathrm{val}}(T)$. For sum, $\widehat{\mathrm{val}}(T) = (\mathrm{true}(T),
\#\text{rule nodes})$ by induction. For max, by induction $\widehat{\mathrm{val}}(T)$ is the
lexicographic maximum over root-to-leaf paths of (true cost of the path, number of rules on it); its
first component is the true critical-chain cost, because adding a constant preserves the
lexicographic order. The lexicographic minimum has the least first component and, among those, the
least second component. (3) holds because the order compares first components first. Finiteness of
derivation trees is what excludes zero-cost cycles: a cycle gives no finite tree, so it cannot lower a
value. In the non-strict system with true costs only, a fact supported only by a zero-cost cycle
has many fixed-point values; the lexicographic system has exactly one, $\infty$. $\square$

**Proposition 5.5 (what is bounded).** Ramalingam and Reps' DynamicSWSF-FP, and Theorem 3.4,
apply to the lexicographic system, with $\|\delta\|$ measured on the change of the lexicographic
output. This does not contradict the unboundedness result: the lexicographic output refines the
true output, so $\|\delta_{\mathrm{lex}}\| \ge \|\delta_{\mathrm{true}}\|$, and it can be much larger.
Example: a chain $f_1 \leftarrow f_0$, ..., $f_k \leftarrow f_{k-1}$ of zero-cost rules with $f_0$
derived by a long zero-cost path; inserting a shortcut to $f_0$ changes the step count of all
$f_j$ and no true cost. A bounded lexicographic update is therefore bounded in the size of the
change of (cost, steps), not of cost alone.

*Remark 5.6 (the code).* The code uses the pairs, packed into one integer by the order embedding
$(c, s) \mapsto K c + s$ with $K = 2^{20}$ (`model::STEP`). For pairs with $s < K$ the embedding is
strictly increasing in the lexicographic order and turns pair addition into integer addition, and
$\max$ of packed values is the packed lexicographic maximum, so both semantics are computed exactly
by the unchanged solvers; every weight is an integer $\ge 1$, so A1 holds and Theorem 3.4 applies.
Exactness needs $s < K$ for every value compared. For LB (max rule) $s$ is at most the number of
facts on one chain, and for UB (pay once) at most $|\mathcal{R}|$; for tree values (sum rule, steps
counted with repeats) $s$ can grow exponentially with the depth of the system. The code therefore
checks that every reported witness tree has fewer than $K$ rule nodes (`Analyzer::finish`), and it
stops on any overflow of a 64-bit value (`model::add_cost`, assumption A0) instead of wrapping.
`tests/solver.rs` (`lexicographic_costs_are_exact`) compares both solvers with an independent
recursion over (cost, steps) tuples on 2,000 random systems with many cost ties, and checks that a
cheaper derivation behind 500 free steps beats a dearer one-step derivation, which the earlier rule
(each free step costing 1 unit) got wrong. Rounding $-\ln p$ to $10^{-6}$ remains, an error of up
to half a unit per step that no order of steps can remove.

---

## 6. N4: the cost bracket

### 6.1 One stage

**Definition 6.1.** For a rule set $Q$ and initial facts $I$ let $\mathrm{Cl}(Q, I)$ be the least set
containing $I$ and closed under the rules of $Q$. Here $I = \{\mathrm{Exec}(x_0)\}$, of cost 0.
$\mathrm{OPT}(g) = \min\{w(Q) : \mathrm{Exec}(g) \in \mathrm{Cl}(Q, I)\}$ is the pay-each-step-once
minimum; computing it is the minimum AND/OR solution graph problem, NP-hard (Sahni 1974). For a
witness tree $T$ (`solver::witness`) let $W(T)$ be its set of distinct rules. The engine reports
$\mathrm{LB} = x^{\max}$, $\mathrm{TREE} = x^{\mathrm{sum}}$ and $\mathrm{UB} =
\min(w(W(T^{\mathrm{sum}})), w(W(T^{\max})))$ (`Analyzer::finish`).

**Theorem 6.2 (N4, one stage).** $\mathrm{LB} \le \mathrm{OPT} \le \mathrm{UB} \le \mathrm{TREE}$.

*Proof.* (LB ≤ OPT.) Let $Q$ be optimal and list $\mathrm{Cl}(Q, I)$ as $f_1, \dots, f_N$, each
$f_j$ either in $I$ or derived by a chosen rule $r_j \in Q$ from earlier facts. Define $h(f_j) = 0$
for $f_j \in I$ and $h(f_j) = w_{r_j} + \max_{b \in \mathrm{body}(r_j)} h(b)$. By induction and
monotonicity, $x^{\max}(f_j) \le e^{\max}_{r_j}(x^{\max}) \le h(f_j)$. Unfolding the maximum,
$h(f_j)$ is the total weight of a chain $f_j = f_{a_0}, f_{a_1}, \dots$ with strictly decreasing
indices; the facts on it are distinct, so their chosen rules are distinct, and $h(f_j) \le w(Q)$.

(OPT ≤ UB.) Every fact of a witness tree is in $\mathrm{Cl}(W(T), I)$ (induction on the tree; the
only init leaf is $\mathrm{Exec}(x_0)$), so each witness is a solution.

(UB ≤ TREE.) $w(W(T^{\mathrm{sum}})) \le$ the sum of the weights of $T^{\mathrm{sum}}$ with
multiplicity $= x^{\mathrm{sum}}$, which the code asserts (`tree_sum`). $\square$

**Example 6.3 (all three inequalities strict).** Facts $X$ (init 0) and $g$; three alternatives:

* route 1: $g \leftarrow a, b$ (1); $a \leftarrow c$ (1); $b \leftarrow c$ (1); $c \leftarrow X$ (10);
* route 2: $g \leftarrow p, q$ (1); $p \leftarrow s$ (1); $q \leftarrow s, t$ (1); $s \leftarrow X$ (4);
  $t \leftarrow X$ (7);
* route 3: $g \leftarrow e_1, e_2, e_3, e_4$ (1); $e_i \leftarrow X$ (6) for each $i$.

Max values: route 1 gives 12, route 2 gives 9, route 3 gives 7, so $\mathrm{LB} = 7$ with the
route 3 witness (pay-once 25). Sum values: 23, 18, 25, so $\mathrm{TREE} = 18$ with the route 2
witness (pay-once 14). $\mathrm{UB} = \min(14, 25) = 14$. The optimum is route 1, $\mathrm{OPT} =
13$. So $7 < 13 < 14 < 18$ (checked by exhaustive search over all rule subsets).

On an engine network (instance I2 of `n2_gadget.md`, level C3) the values are $\mathrm{LB} =
1{,}203{,}706 < \mathrm{OPT} = \mathrm{UB} = 1{,}560{,}386 < \mathrm{TREE} = 3{,}691{,}130$ (hand
computation agrees with the binary; OPT = UB because every rule of the witness is necessary).

### 6.2 Staged scenarios

Consider stages $0, 1, \dots, m$ with rule systems $\mathcal{R}_0, \dots, \mathcal{R}_m$ (σ0 → σ1:
$m = 1$; σ0 → σ1 → σ0': $m = 2$ and $\mathcal{R}_2 = \mathcal{R}_0$). Rules are identified across
stages by their rule id; a rule kept by `refresh_flow`, and every static rule, has the same id in
every stage. Let $\mathcal{R}^P$ be the rules with a privileged head and $\mathcal{R}^N$ the others.

**Definition 6.4 (staged attacks).** A staged attack is $(Q_0, \dots, Q_m)$ with $Q_i \subseteq
\mathcal{R}_i$, $X_0 = \mathrm{Cl}(Q_0, I)$, and $X_i = \mathrm{Cl}(Q_i, I \cup (\mathrm{Priv} \cap
X_{i-1}))$; it reaches $g$ if $\mathrm{Exec}(g) \in X_m$ (privileges carry, so this includes goals
reached earlier). Two costs:
$$\mathrm{cost}_\cup = w\Big(\bigcup_i Q_i\Big), \qquad \mathrm{cost}_{\mathrm{sep}} = w\Big(\bigcup_i Q_i \cap \mathcal{R}^P\Big) + \sum_i w(Q_i \cap \mathcal{R}^N).$$
$\mathrm{cost}_{\mathrm{sep}}$ buys a privilege once but repeats, in every stage where it is used, a
step that only establishes a network fact; this is assumption A5 read as accounting (network facts
do not carry over, so the steps that produce them are redone). $\mathrm{OPT}_\cup$ and
$\mathrm{OPT}_{\mathrm{sep}}$ are the minima. $\mathrm{LB}_m = x^{m,\max}$ and $\mathrm{TREE}_m =
x^{m,\mathrm{sum}}$ (stage values with floors from the previous stage, Definitions 1.18 and 1.20).
For a stage-$m$ witness, expand every carried leaf by the previous stage's witness of that fact,
recursively (`finish`, `finish_retreat`), and let $W_i$ be the distinct rules used for stage $i$.
$\mathrm{UB}_\cup = \min_{\mathrm{sem}} w(\bigcup_i W_i)$ is what the code reports;
$\mathrm{UB}_{\mathrm{sep}}$ is the same with $\mathrm{cost}_{\mathrm{sep}}$.

**Theorem 6.5 (N4, staged).**

1. $\mathrm{OPT}_\cup \le \mathrm{OPT}_{\mathrm{sep}} \le \mathrm{UB}_{\mathrm{sep}} \le
   \mathrm{TREE}_m$ and $\mathrm{OPT}_\cup \le \mathrm{UB}_\cup \le \mathrm{UB}_{\mathrm{sep}}$.
2. $\mathrm{LB}_m \le \mathrm{OPT}_{\mathrm{sep}}$.
3. $\mathrm{LB}_m \le \mathrm{OPT}_\cup$ is false for general AND/OR systems (Example 6.7).
4. For rule systems built by the engine, $\mathrm{LB}_m \le \mathrm{OPT}_\cup + \varepsilon\, m\, U$,
   where $U$ is the number of use and open-mgmt rules in an optimal union attack.

*Proof.* (1) $\mathrm{cost}_\cup \le \mathrm{cost}_{\mathrm{sep}}$ termwise. The expanded witness is a
staged attack (each carried leaf is derived by its previous-stage witness, and the stage witness
derives the goal from the carried leaves), so $\mathrm{OPT} \le \mathrm{UB}$ for both costs. For
$\mathrm{UB}_{\mathrm{sep}} \le \mathrm{TREE}_m$, take the sum witness: a carried leaf $p$ in stage
$i$ has value $x^{i-1,\mathrm{sum}}(p)$, which is the tree sum of its stage-$(i-1)$ witness, so
$\mathrm{TREE}_m$ is the sum, with multiplicity, of all rule weights of the fully expanded tree.
That is at least $\sum_i w(W_i) \ge \mathrm{cost}_{\mathrm{sep}}$.

(2) Let $(Q_i)$ be $\mathrm{cost}_{\mathrm{sep}}$-optimal. For each stage list $X_i$ with its initial
facts $I \cup (\mathrm{Priv} \cap X_{i-1})$ first and choose rules as in Theorem 6.2. Define $h_i$ as
there, with carried leaves valued at $h_{i-1}$. By induction over stages and facts,
$x^{i,\max} \le h_i$ (floors are previous-stage values, bounded by $h_{i-1}$). Unfolding,
$h_m(\mathrm{Exec}(g))$ is the weight of a chain that consists of a stage-$m$ part down to a carried
leaf, then a stage-$(m-1)$ part, and so on. Within a part the rules are distinct. Suppose a rule $r$
occurs in two parts $i > j$. Its head $f$ is derived in stage $j$, so $f \in X_j$. If $f$ were
privileged it would be an initial fact of stage $i$, never derived there, so $r$ would not be on part
$i$. Hence every rule that occurs in several parts is in $\mathcal{R}^N$, and the chain weight is at
most $w(\bigcup_i Q_i \cap \mathcal{R}^P) + \sum_i w(Q_i \cap \mathcal{R}^N)$.

(4) Continue the argument of (2) with a $\mathrm{cost}_\cup$-optimal attack. Let $r$ occur on parts
$i > j$ and let the chain leave $r$ on part $i$ through body fact $y$. If $y$ were privileged:
$y \in X_j$ (as $r$ is used in stage $j$), so $y$ is an initial fact of stage $i$ and the part ends at
$y$; below it the chain follows $y$'s derivation in the first stage $j^\ast \le j$ that derives $y$,
where every fact on it precedes $y$ in the listing, and $r$, which needs $y$, is not the chosen rule
of any of them; stages before $j^\ast$ do not contain $y$, so $r$ cannot be used there. Then $r$
would occur only once, a contradiction. So $r$ has a non-privileged head, a non-privileged body
element, and lies in two stage systems; by Observation 1.13(c) it is a use or open-mgmt rule of
weight $\varepsilon$. Each such rule occurs at most once per part, so at most $m$ extra times, and
the chain weight is at most $\mathrm{cost}_\cup + \varepsilon m U$.

(3) Example 6.7. $\square$

**Corollary 6.6.** For engine graphs, $\mathrm{LB}_m - \varepsilon m U \le \mathrm{OPT}_\cup \le
\mathrm{UB}_\cup \le \mathrm{TREE}_m$, and $\mathrm{LB}_m \le \mathrm{OPT}_{\mathrm{sep}} \le
\mathrm{UB}_{\mathrm{sep}} \le \mathrm{TREE}_m$ exactly. The code asserts $\mathrm{LB}_m \le
\mathrm{UB}_\cup$ (`finish`, `finish_retreat`). We could not prove that this assertion never fails: a
violation needs a critical chain that re-derives use or open-mgmt rules across stages and a witness
with fewer than that many off-chain rules outside the union, and it is then at most
$\varepsilon m U$ ($\varepsilon$ is one bookkeeping step: cost 0 and one step, so the cost parts
always satisfy $\mathrm{LB}_m \le \mathrm{OPT}_\cup$ and only the step counts can differ). This is open item O3. Three ways to
make the staged bracket a theorem: report $\mathrm{UB}_{\mathrm{sep}}$ (recommended, since it matches
A5); or keep $\mathrm{UB}_\cup$ and state the lower bound as $\mathrm{LB}_m - \varepsilon m U$; or
relax the assertion by that amount.

**Example 6.7 (union semantics breaks the lower bound in general).** Privileged facts $p, g$; $X$ has
init 0. Stage σ0: $y_1 \leftarrow X$ (1), $y_2 \leftarrow X$ (1), $f \leftarrow y_1, y_2$ (10),
$p \leftarrow f$ (1). Stage σ1 (the lie removed the network fact $y_1$ and made it depend on the
lie): $L \leftarrow p$ (1), $y_1 \leftarrow L$ (1), $y_2 \leftarrow X$ (1), $f \leftarrow y_1, y_2$
(10, the same rule as in σ0), $z \leftarrow L$ (1), $g \leftarrow f, z$ (1). Max: $x^0(p) = 12$,
$L = 13$, $y_1 = 14$, $f = 24$, $z = 14$, $\mathrm{LB} = 25$. The union optimum pays the rule $f
\leftarrow y_1, y_2$ once: $\mathrm{OPT}_\cup = 17$; $\mathrm{OPT}_{\mathrm{sep}} = 28$;
$\mathrm{TREE} = 42$ (checked by exhaustive search). The rule $f \leftarrow y_1, y_2$ has a
non-privileged head and weight 10; Observation 1.13 rules out such a rule in engine graphs except
with weight $\varepsilon$.

**The retreat stage.** Theorem 6.5 is stated for any $m$ and covers σ0 → σ1 → σ0' ($m = 2$): the
code expands σ0' initial leaves through their σ1 witnesses and those through σ0 witnesses
(`finish_retreat`), which is the expanded witness of Definition 6.4.

---

## 7. N2: complexity of planning with routing lies

### 7.1 The problem

The engine evaluates one lie per scenario. To ask how hard it is to plan several lies, we define the
multi-lie version, ignoring costs (reachability only).

**Definition 7.1 (plans).** A state is a network $N_j$ (link attributes; for C4 also the set of
active prefix lies). An action $a = (r, \mu)$ is a menu item $\mu \in \mathrm{Menu}_{N_j}(r)$ of a
controllable router $r$ (Definition 1.17, items M1 to M4; with C4 also M5 and the action
$\mathrm{retreat}$, which restores the link attributes of $N_0$ and drops all prefix lies). Applying
it gives $N_{j+1}$. For a plan $a_1, \dots, a_\ell$:
$X_0 = \mathrm{Cl}(\mathcal{R}(N_0), I)$; action $a_{j+1}$ requires $\mathrm{Ctrl}(r_{j+1}) \in
X_j$; $X_{j+1} = \mathrm{Cl}(\mathcal{R}(N_{j+1}), I \cup (\mathrm{Priv} \cap X_j))$. Here
$\mathcal{R}(N)$ is the level-C2 rule system of $\mathrm{SPF}(N)$ (with the hijack rules of
Definition 1.19 for active prefix lies). The plan reaches goal $g$ if $\mathrm{Exec}(g) \in X_\ell$.

**LIE-PLAN.** Input: a network, a goal $g$, an integer $k$. Question: is there a plan of at most $k$
actions that reaches $g$? (LIE-PLAN-C4: with M5 and retreat.)

*Consistency with the engine.* For $k \le 1$, LIE-PLAN asks whether the goal's C3 result is
non-null: by Lemma 1.15 a value is finite iff a derivation exists; the lie gating in $\mathcal{R}_1$
is satisfiable exactly when $\mathrm{Ctrl}(r) \in X_0$, which `run_scenario` requires; floors are
carried privileges. Lies are cumulative in Definition 7.1, as in OSPF, where a router keeps lying
until it stops.

### 7.2 Membership in NP (N2a)

**Lemma 7.2 (monotonicity).** $\mathrm{Cl}(Q, I)$ is monotone in $I$. So carrying more privileges
never removes a fact, and a plan stays successful if extra privileges appear at any stage.

**Lemma 7.3 (shortening).** Let $\mathcal{A}$ be the number of link attributes ($4|\mathcal{L}|$:
two costs and two withdrawal flags per link; for C4 add one flag per (router, subnet)). If a plan of
length $\ell$ reaches $g$, so does a plan of length at most $\min(\ell, (|\mathrm{Priv}| + 1)(\mathcal{A}
+ 1))$.

*Proof.* Split the plan at the stages where $\mathrm{Priv} \cap X_j$ grows; there are at most
$|\mathrm{Priv}|$ such stages, so at most $|\mathrm{Priv}| + 1$ stretches. Inside a stretch the
privileges are fixed, so every action of the stretch is by a router controlled at its start. The
state at the end of the stretch is determined by the state at its start, the last retreat in the
stretch (if any), and, for each attribute, the last action after that retreat that sets it. Keep
only that retreat and those last-setting actions, in their original order; this gives the same end
state with at most $\mathcal{A} + 1$ actions, each by a router controlled at the start of the
stretch, and never more actions than before. By Lemma 7.2 the privileges at the end of each
shortened stretch contain the original ones, so the goal is still reached. $\square$

**Theorem 7.4 (N2a).** LIE-PLAN and LIE-PLAN-C4 are in NP, for $k$ in binary.

*Proof.* By Lemma 7.3 we may assume $k \le (|\mathrm{Priv}| + 1)(\mathcal{A} + 1)$, a polynomial. A
certificate is the plan. Checking it needs, per stage, one SPF ($O(n m \log n)$), the evaluation of
all groups (polynomial, Definitions 1.9 and 1.10), building the rules and one closure (linear in
the rule system). $\square$

### 7.3 NP-hardness (N2b)

**Set Cover.** Given a universe $\{1, \dots, m\}$, sets $S_1, \dots, S_s$ and $k$: are there at most
$k$ sets whose union is the universe? NP-complete (Karp 1972).

**Construction $N(U, \mathcal{F})$.** (Full recipe, JSON and worked instances: `n2_gadget.md`.)

* Routers: $A$ (attacker edge), $B$ (hub), $P_e$ and $Q_e$ for every element $e$, and $T_j$ for every
  set $j$. Only the $T_j$ are controllable: weakness $p = 0.5$, $\mathrm{MgmtFrom}(T_j) =
  \{\mathrm{INET}\}$. No router is stateful.
* Links, written (a, b, $c(a \to b)$, $c(b \to a)$): $(A, B, 1000, 1000)$; for each $e$: $(B, P_e,
  1000, 1000)$, $(B, Q_e, 1000, 1000)$, $(P_e, Q_e, 10, 10)$; for each $j$: $(A, T_j, 1, 65535)$, and
  for each $e \in S_j$: $(P_e, T_j, 1, 65535)$ and $(T_j, Q_e, 65535, 65535)$.
* Subnets: inet (zone INET) on $A$; $c_e$ (zone $CZ_e$) on $P_e$; $h_e$ (zone $Z_e$) on $Q_e$.
* Hosts: the attacker $X$ in inet; client $a_e$ in $c_e$; server $s_e$ in $h_e$ offering login, no
  vulnerabilities anywhere.
* Sessions: for each $e$, a cleartext login from $a_e$ to $s_e$.
* Deny rules: at $Q_e$, deny $(z \to Z_e, \text{login})$ for every zone $z \notin \{Z_{e-1}, CZ_e\}$,
  where $Z_0 = \mathrm{INET}$ (INFRA included).
* Goal: $s_m$. Lie budget: $k$.

Sizes: $2 + 2m + s$ routers, $1 + 3m + s + 2\sum_j |S_j|$ links, $2m^2$ deny rules, $1 + 2m$ hosts,
$m$ sessions: polynomial.

**Lemma 7.5 (take-over).** In σ0, $\mathrm{Ctrl}(T_j) \in X_0$ for every $j$, and no other router can
be controlled.

*Proof.* The Mgmt flow from inet to $T_j$ goes over the direct arc $A \to T_j$ (cost 1); no deny rule
names INFRA as a destination, $T_j$ admits INET, and a return path exists (no wildcard rules). So
$\mathrm{Rhit}(T_j) \leftarrow \mathrm{Foot}(\mathrm{inet}), \mathrm{Reach}$ and the take-over rule
apply. Only $T_j$ have weaknesses. $\square$

**Lemma 7.6 (the chain).** In every stage of every plan (any sequence of M1 to M4 actions):

1. $\mathrm{Hit}(h_e, \text{login}) \in X_j$ only if $\mathrm{Foot}(h_{e-1}) \in X_j$ (for $e = 1$:
   $\mathrm{Foot}(\mathrm{inet})$), and conversely that foothold suffices;
2. the only rule with head $\mathrm{Exec}(s_e)$ is login, so $\mathrm{Exec}(s_e) \in X_j$ iff
   $\mathrm{Cred}(s_e, \text{login})$ and $\mathrm{Hit}(h_e, \text{login})$ are available (derived or
   carried);
3. the only rules with head $\mathrm{Cred}(s_e, \text{login})$ are sniff rules for session $e$.

Hence $\mathrm{Exec}(s_m) \in X_\ell$ iff $\mathrm{Cred}(s_e, \text{login})$ was obtained, in some
stage, for every $e$.

*Proof.* (1) For a source of zone $z \notin \{Z_{e-1}, CZ_e\}$, the target router $Q_e$ is in $B_f$,
and blocked vertices are never visited, also with a free router; so neither reach nor re-route rules
exist. Zone $Z_{e-1}$ (INET for $e=1$) belongs only to subnet $h_{e-1}$ (inet), and $CZ_e$ only to
$c_e$, whose foothold needs $\mathrm{Exec}(a_e)$, which has no rule (no vulnerability, not a
server). Router endpoints have zone INFRA, which is denied. Conversely, in every reachable state the
links between $A$ and $B$ and between $B$ and $Q_e$ are usable (only $T_j$ act, and only on their own links), so by Lemma 1.4
forwarding from $A$ or $Q_{e-1}$ reaches $Q_e$; no router other than $Q_e$ has a rule with
destination zone $Z_e$, and replies are never blocked (no wildcard rules). So the Svc flow is ok and
$\mathrm{Hit}(h_e, \text{login})$ follows from the foothold. (2), (3): the hosts have no
vulnerabilities and session $e$ is the only session with server $s_e$. The last claim follows by
induction on $e$, with Lemma 7.2 for carried privileges. $\square$

**Lemma 7.7 (interception).** Let $N'$ be reached from $N_0$ by M1 to M4 actions. For every element
$e$:

1. if no $j$ with $e \in S_j$ has $c'(T_j \to Q_e) = 1$ on a usable link, then the only shortest
   $P_e \to Q_e$ path is the direct link, and no controllable router is on the session's path;
2. if $J$ is a set of indices and $N'$ is obtained by applying M4 at every $T_j$, $j \in J$, then for
   every $e \in \bigcup_{j \in J} S_j$ every shortest $P_e \to Q_e$ path passes a $T_j$ with $j \in J$,
   and session $e$ is ok.

*Proof.* The neighbours of $Q_e$ are $P_e$, $B$ and the $T_j$ with $e \in S_j$; the costs on the
$P$, $Q$, $A$, $B$ sides never change. A simple path from $P_e$ that enters $Q_e$ from $P_e$ is the
direct link (cost 10); one that enters from $B$ costs at least 1000; one that enters from $T_j$
costs at least $c'(T_j \to Q_e) \in \{1, 65535\}$. (1) Every alternative costs more than 10, so the
direct link is the unique shortest path, with on-path set $\{P_e, Q_e\}$ (not controllable).
(2) With M4 at $T_j$, $j \in J$, $e \in S_j$: the path $P_e \to T_j \to Q_e$ costs 2, so the distance
is at most 2, and every path of cost $\le 2$ ends with an arc $T_{j'} \to Q_e$ of cost 1, which exists
only for $j' \in J$. The return path $Q_e \to P_e$ is the direct link ($Q_e$'s other out-costs are 1000
and 65535). The session's zones $CZ_e \to Z_e$ are admitted at $Q_e$ and no other router has a rule
for them; replies are never blocked. So the session group is ok and its on-path set contains a
controlled $T_{j'}$. $\square$

**Theorem 7.8 (N2b).** $(U, \mathcal{F}, k) \in$ Set Cover iff $(N(U, \mathcal{F}), s_m, k) \in$
LIE-PLAN. Hence LIE-PLAN is NP-hard.

*Proof.* ($\Rightarrow$) Let $J$ be a cover with $|J| \le k$. By Lemma 7.5 all $T_j$ are controlled in
σ0. Apply M4 at each $T_j$, $j \in J$ (M4 is offered, since every $T_j$ has at least two links with
own cost 65535). In the last state, by Lemma 7.7(2), every session $e$ is ok with a controlled $T$ on
its path, so the carries and sniff rules give every credential, and Lemma 7.6 gives
$\mathrm{Exec}(s_m)$.

($\Leftarrow$) Let a plan with at most $k$ actions reach $s_m$. By Lemma 7.6, for every $e$ some
stage derives $\mathrm{Cred}(s_e)$ through a sniff rule, so some controllable router, that is some
$T$, is on session $e$'s forward path in that stage. By Lemma 7.7(1), in that stage $c(T_j \to Q_e)
= 1$ for some $j$ with $e \in S_j$. That cost starts at 65535 and only $T_j$'s own M1 (on that link)
or M4 can set it to 1, so the plan contains such an action. Map each action of $T_j$ to $S_j$; the
images of the plan's actions cover the universe, with at most $k$ sets. $\square$

The gadget was built and run on the release binary (`ospfag analyze --check-undo`) for five
instances; the ladder results, the menu and failure counts, and the cover property for every subset
of sets agreed with Lemma 7.7 and Theorem 7.8 (`n2_gadget.md`, Section 5).

### 7.4 Fixed k (N2c) and parameterised complexity (N2d)

**Theorem 7.9 (N2c).** LIE-PLAN can be decided in $O(M^k \cdot k \cdot \Pi)$, where $M =
\sum_{r \text{ controllable}} (3 \deg(r) + 1)$ (plus the prefix items for C4, plus 1 for retreat) and
$\Pi$ is the polynomial cost of one stage check. For fixed $k$ this is polynomial, $|N|^{O(k)}$.

*Proof.* Enumerate the at most $\sum_{\ell \le k} M^\ell \le 2M^k$ action sequences and check each in
$k$ stages. $\square$

**Theorem 7.10 (N2d).** LIE-PLAN parameterised by $k$ is W[2]-hard, hence W[1]-hard, and is in
W[P].

*Proof.* The construction of Theorem 7.8 runs in polynomial time and keeps the parameter ($k' = k$),
so it is a parameterised reduction from Set Cover parameterised by $k$, which is W[2]-complete
(it is equivalent to Dominating Set; Downey and Fellows 1999; Cygan et al. 2015). For W[P]: a
nondeterministic algorithm guesses $k$ actions with $k \lceil \log_2 M \rceil$ bits and checks them
in polynomial time; by the machine characterisation of W[P] (Flum and Grohe 2006), a problem
decidable with $f(k) \log |x|$ nondeterministic bits in $f(k) \cdot \mathrm{poly}(|x|)$ time is in
W[P]. $\square$

*Remark 7.11 (lower bound under ETH).* A Dominating Set instance with $n$ vertices gives a Set Cover
instance with $n$ elements and $n$ sets, and then a network of size $O(n^2)$ with the same $k$. Under
the Exponential Time Hypothesis Dominating Set has no $f(k) n^{o(k)}$ algorithm (see Cygan et al.
2015, Chapter 14), so LIE-PLAN has no $f(k) |N|^{o(k)}$ algorithm either; the enumeration of Theorem
7.9 is optimal up to the constant in the exponent. Membership in W[2] is open.

### 7.5 Extension to C4 (prefix lies and retreat)

**Theorem 7.12 (N2-C4).** LIE-PLAN-C4 is NP-hard and W[2]-hard.

*Proof.* Use the same reduction, after mapping every Set Cover instance in which some element lies
in no set to a fixed no-instance (for example the gadget for $m = 1$ with no sets: it has no
controllable router, so no action exists and no credential can be obtained). Retreat restores
routing in which, by Lemma 7.7(1), no session is intercepted, so it never yields a credential. A
prefix lie by $T_j$ on subnet $s$ changes only the treatment of traffic to and from $s$
(Definition 1.19); among the sessions, only session $e$ has its server in $h_e$, so a prefix lie
yields at most one credential, $\mathrm{Cred}(s_e)$ for $s = h_e$; map it to any set containing $e$.
Lemma 7.7 still applies to every session whose server subnet is not hijacked, because prefix lies do
not change link attributes. The rest of the proof of Theorem 7.8 is unchanged. $\square$

*Remarks.* (a) Hardness holds already for networks with one area, no stateful routers, filters only
at destination routers, no host vulnerabilities, lies only of type M4, and every lie by a different
router. (b) With a cost budget the problem stays NP-hard; with $k = 0$ and pay-once costs it is
Sahni's minimum AND/OR solution graph problem, NP-hard without any lie. (c) Whether LIE-PLAN with
unbounded $k$ (any number of lies) is polynomial is open: lies can destroy reachability, so a
greedy "apply every lie" strategy is not correct in general.

### 7.6 N3: the minimum lie

**The problem (MIN-LIE).** A single-area network, a router $r$ the attacker controls, a target pair
of routers $(s, t)$ with $r \notin \{s, t\}$, and a set $P$ of protected pairs. Find new costs
$c'(r \to x)$ for $r$'s own usable links (whole numbers in $1..65535$; all other costs fixed) so that
$r$ lies on some shortest $s \to t$ path (the *shared* variant) or on all of them (the *exclusive*
variant), and every pair in $P$ keeps exactly its set of shortest paths, changing as few of $r$'s
links as possible. Write $\Delta_x = c'(r \to x) - c(r \to x)$ for the shift of link $x$, $d$ for
distances with the current costs and $d_{-r}$ for distances in the graph without $r$.

**Lemma 7.13.** (a) The shifts change neither $d(a, r)$ for any $a$ nor any distance in the graph
without $r$. (b) For $b \ne r$, every path from $a$ to $b$ either avoids $r$ (a path of the *avoid
class*) or reaches $r$ once and leaves it over one link $x$ (a path of *class $x$*). The cheapest
path of class $x$ costs $B_x(a, b) + \Delta_x$ with $B_x(a, b) = d(a, r) + c(r \to x) + d_{-r}(x, b)$,
and every path of class $x$ moves by exactly $\Delta_x$; paths of the avoid class do not move, the
cheapest costing $A(a, b) = d_{-r}(a, b)$ ($\infty$ if $a = r$).

*Proof.* (a) A shortest path to $r$ ends at its first visit of $r$ and uses no link leaving $r$; a
path in the graph without $r$ uses none either. (b) A shortest path visits $r$ at most once (costs
are positive); a path of class $x$ uses exactly one link of $r$, namely $x$, so its cost moves by
$\Delta_x$. A flow into $r$ ($b = r$) uses no link of $r$ and never moves. $\square$

**Lemma 7.14.** Let $(a, b)$ be a pair with $d(a, b) < \infty$ and $M$ its *cheapest classes*, the
classes that contain a shortest path. Its set of shortest paths is unchanged by the shifts iff all
classes in $M$ move by the same amount $\delta$ ($\delta = 0$ if the avoid class is in $M$) and
every class outside $M$ stays strictly dearer than $d(a, b) + \delta$:
$\Delta_x = \delta$ for $x \in M$; $\delta \le A(a, b) - d(a, b) - 1$ if the avoid class is not in
$M$; and $\Delta_z - \delta \ge d(a, b) - B_z(a, b) + 1$ for every link class $z \notin M$.

*Proof.* Inside a class all paths move alike (Lemma 7.13), so the order inside a class is kept and
the shortest paths of the pair are the shortest paths of its cheapest classes. The set is unchanged
iff the cheapest classes after the shift are exactly $M$, which is the stated condition. $\square$

All conditions of Lemma 7.14, the target condition $\Delta_x \le A(s, t) - B_x(s, t)$ (minus 1 in the
exclusive variant) for the link $x$ that carries the target, the bounds $1 \le c + \Delta \le 65535$,
and $\Delta_x = 0$ for the links that are not changed are *difference constraints*
($\Delta_u - \Delta_v \le k$ with an extra zero variable).

**Proposition 7.15 (N3).**

1. *No stealth* ($P = \emptyset$). The target already passes $r$ iff $\min_x B_x(s, t) \le A(s, t)$
   ($<$ in the exclusive variant); otherwise one changed link suffices iff some link $x$ has
   $B_x(s, t) < \infty$ and $1 \le A(s, t) - B_x(s, t) + c(r \to x)$ (minus 1 exclusive), with exactly
   the new costs from 1 up to that value; otherwise it is impossible. Two Dijkstra runs decide it.
2. *Stealth.* Whether a given set $Z$ of $r$'s links can be changed so that the target passes $r$
   and every protected pair keeps its paths is a system of difference constraints in the shifts,
   decided (with integer costs) by Bellman-Ford over $\deg(r) + 1$ variables after $|P| + 1$
   Dijkstra runs of each kind: $O((|P| + 1)(m + n \log n) + \deg(r)^2 (|P| + 1)\deg(r))$ per set.
   So the decision version (is there a stealthy lie at all) is polynomial: take $Z$ = all links.
3. The fewest changed links is found by trying the sets $Z$ in order of size, $O(2^{\deg(r)})$
   sets: fixed-parameter tractable in the degree of $r$. Two changed links can be needed and one
   cannot do: a protected pair with equal shortest paths over two links of $r$ forces both to move
   together (Lemma 7.14), as in `tests/minlie.rs` (`min_lie_needs_two_links`).

*Proof.* (1) With $P = \emptyset$ the only constraints are the target bound on the carrying link and
the boxes; other links need not change. (2) Lemma 7.14 and the target condition are difference
constraints; a system of difference constraints with integer bounds has an integer solution iff its
constraint graph has no negative cycle, which Bellman-Ford decides, and the target passes $r$ over
some link of $Z$ iff one of the $|Z|$ systems (one per carrying link) is feasible. (3) A minimum set
has no link with shift 0 (removing it gives a smaller working set), so trying sets in order of size
finds the minimum. $\square$

The report expected the integer version to be hard by analogy with Bley (2007), whose inverse
shortest path problems set the weights of the whole network. With only the lying router's own costs
free, the decision problem is polynomial, integer costs included. Whether the fewest-changed-links
version is NP-hard when $\deg(r)$ is unbounded is open; the code tries all sets of $r$'s links up to
degree 14 and sets of at most three links above that, and says which it did (`exhaustive`).

*Code and tests.* `crates/ospfag/src/minlie.rs` (`min_lie`; command `ospfag minlie`).
`crates/ospfag/tests/minlie.rs` compares it with brute force on random networks: every assignment
of new costs to $r$'s links in a range wide enough to cross every threshold, the target judged by
distances, and each protected pair's set of shortest paths compared as the set of links on some
shortest path. The fewest changed links, every proposed change, and the exact interval of working
costs of every single link agree in every case; two hand-made networks cover a protected pair whose
only shortest path uses the target's link (one change works) and one with equal shortest paths over
two links of $r$ (two changes are needed).

---

## 8. Gaps, assumptions used, open problems

* **O1 (W-classification).** LIE-PLAN is W[2]-hard and in W[P]; whether it is in W[2] is open.
* **O2 (unbounded k).** Complexity of LIE-PLAN when the number of lies is not bounded.
* **O3 (staged bracket in the code). Closed.** The code now reports $\mathrm{UB}_{\mathrm{sep}}$
  (the first fix of Corollary 6.6): `staged_pay_once` in `engine.rs` pays a rule with a privileged
  head once over all stages and a rule with a non-privileged head once per stage that uses it. By
  Theorem 6.5(1, 2), $\mathrm{LB}_m \le \mathrm{OPT}_{\mathrm{sep}} \le \mathrm{UB}_{\mathrm{sep}}
  \le \mathrm{TREE}_m$, so the assertion in `finish` and `finish_retreat` is now a theorem. With one
  stage, $\mathrm{UB}_{\mathrm{sep}} = \mathrm{UB}_\cup$. On the golden corpus of the retired Python
  reference, 8 of 2,502 traced lie results changed, each by exactly 4 units ($4\varepsilon$); no
  ladder result changed. The Section 5.1 values of `n2_gadget.md` are $\mathrm{UB}_\cup$ values;
  the gadget tests (`crates/ospfag/tests/n2_gadget.rs`) allow the few extra $\varepsilon$ units.
* **O4 (decremental special case, T7).** Shiloach and Even (1981) give $O(mn)$ total time for
  decremental single-source shortest paths with hop costs. The code has it for attack graphs without
  AND nodes, every step counted as 1, under deletions only (a campaign that only patches):
  `solver::EsTree` keeps a level and an in-edge pointer per vertex, a level only grows and each growth
  rescans the in-edges once, so all deletions together cost $O(mn)$; `tests/solver.rs` compares the
  levels with a breadth-first search from scratch after every deletion of 400 random graphs. Our
  attack graphs have AND nodes (using a service needs a foothold and a reachable flow), so this does
  not replace the engine's solver; extending the bound to AND nodes stays open, as the report says.
* **G1 (T3 in the code). Closed.** The code packs (cost, steps) pairs exactly (Remark 5.6); the
  earlier code charged each bookkeeping step 1 unit, an approximation of the lexicographic order.
* **G2 (routing layer). Closed for the Dijkstra term.** The $n^2 + |\mathrm{NH}|$ terms of
  Proposition 2.5 are gone from the code (`routing::update_in_place`, see the implementation note
  after Proposition 2.5), and a flagged source no longer runs a full Dijkstra: its distance row is
  updated by the dynamic shortest-path method of Ramalingam and Reps for positive costs
  (`routing::dynamic_sssp`): routers whose last shortest-path link from an unaffected router was
  removed or changed are found in order of old distance, reset to their best distance over links
  from unaffected routers, and a Dijkstra continues from them and from the far ends of cost
  decreases. Its correctness is the standard argument (a router not marked keeps a tight link from
  an unaffected router, so its distance cannot rise; every lowered distance is propagated by the
  final Dijkstra); `tests/routing.rs` compares it with a fresh computation after 60,000 batches of
  up to six random changes (a test that also caught a first version which missed a cost decrease
  next to a removal). The remaining routing work is the $O(n |\Delta|)$ scan for flagged sources
  and the next-hop rows. In the final scaling run routing is a median 12% of the profiled what-if
  time at 87 routers and 5% at 327 (`results/RESULTS.md`, scaling); reach re-checks take most of
  the rest.
* **G3 (implementation terms). Closed for Corollary 4.9.** The three implementation changes the
  clean N1 form needs are in the code (Corollary 4.9). Rule removal is still linear in index-list
  lengths ($R_\delta$).
* **G4 (UB tie-breaking).** UB of an incremental state and of a fresh build can differ when
  derivations tie (Remark 4.7); LB and TREE cannot.
* **G5 (model scope).** A0 (no overflow), A3 (consistent LSDB per area, which the partition attack
  breaks), point-to-point links only; several areas without virtual links, transit areas, stub or
  NSSA areas, route summarisation or external routes (Section 1.10). An ABR's status comes from its
  configuration (RFC 2328); FRRouting's default Cisco-style ABR (RFC 3509) differs only when an ABR
  has no full adjacency left in the backbone. The forwarding model is the definition used here; its
  agreement with real routers (FRRouting and BIRD, alone and mixed) and with Batfish is an empirical
  question, not a theorem.
* **G7 (bracket tightness, empirical).** `ospfag-exp exact` computes the true one-stage pay-once
  optimum OPT by two independent exact methods (an integer program and a branch and bound; where
  both finish they agree on every goal). Of 726 goals (431 on random small networks, 295 on
  generated company networks) 718 were solved and 8 stayed unsolved within the limits (3,000,000
  branch and bound nodes, 120 s per integer program; all 8 are server goals of the two 8-access
  networks of seed 8). Within 0.1%, both bounds equal OPT for 620 goals, only LB for 46, only UB for
  24 and neither for 28. On the random small networks both bounds are exact for all 431 goals; every
  gap is on the company networks. Over the 98 goals with a gap, LB is below OPT by a median of 5.5%
  (at most 33.6%) and UB above it by a median of 10.3% (at most 38.9%); OPT is nearer to LB for 62
  of them and nearer to UB for 36. So neither bound is the true cost in general. LB falls short
  when an AND rule's cheaper body facts are not derived inside the derivation of its most expensive
  one (the max rule then does not pay for them); UB exceeds OPT when the union of the witness trees
  is not an optimal plan. This is an observation about these networks, not a theorem;
  `results/exact/summary.md` has the counts.
* **G6 (citations to check).** The wording of the s.w.s.f. definition (Proposition 5.3) and the
  exact form and meaning of $M$ in Ramalingam and Reps' bound should be checked against the paper;
  our proofs do not depend on either.

---

## 9. References

* Cygan, M., Fomin, F. V., Kowalik, Ł., Lokshtanov, D., Marx, D., Pilipczuk, M., Pilipczuk, M.,
  Saurabh, S. (2015). *Parameterized Algorithms*. Springer.
* Dijkstra, E. W. (1959). A note on two problems in connexion with graphs. *Numerische Mathematik*
  1, 269-271.
* Downey, R. G., Fellows, M. R. (1999). *Parameterized Complexity*. Springer.
* Flum, J., Grohe, M. (2006). *Parameterized Complexity Theory*. Springer.
* Karp, R. M. (1972). Reducibility among combinatorial problems. In *Complexity of Computer
  Computations*, 85-103. Plenum.
* Knuth, D. E. (1977). A generalization of Dijkstra's algorithm. *Information Processing Letters*
  6(1), 1-5.
* Moy, J. (1998). OSPF Version 2. RFC 2328.
* Narváez, P., Siu, K.-Y., Tzeng, H.-Y. (2000). New dynamic algorithms for shortest path tree
  computation. *IEEE/ACM Transactions on Networking* 8(6), 734-746.
* Ramalingam, G., Reps, T. (1996a). An incremental algorithm for a generalization of the
  shortest-path problem. *Journal of Algorithms* 21(2), 267-305.
* Ramalingam, G., Reps, T. (1996b). On the computational complexity of dynamic graph problems.
  *Theoretical Computer Science* 158(1-2), 233-277.
* Sahni, S. (1974). Computationally related problems. *SIAM Journal on Computing* 3(4), 262-279.
* Shiloach, Y., Even, S. (1981). An on-line edge-deletion problem. *Journal of the ACM* 28(1), 1-4.
* Bley, A. (2007). Inapproximability results for the inverse shortest paths problem with integer
  lengths and unique shortest paths. *Networks* 50(1), 29-36.
