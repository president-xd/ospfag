# Model differences found by the real-router lab

Both were about stateful routers (`"stateful": true`), i.e. the blocked sets of
`crates/ospfag/src/reach.rs` (`ensure_blocked`, `both`, `must`), and both are now fixed in the
model (2026-11-29, by the main session; the lab never edits the core). Network for both:
`inputs/lab/stateful_example.json` (R2 stateful; costs make paths asymmetric; deny rule on R2
`A -> C *`). Predictions come from the core alone:
`target\release\ospfag.exe predict inputs\lab\stateful_example.json [--change SPEC] --out p.json`.
The runs that found them are kept in
`results/lab/superseded_2026-11-29_old_stateful_rule/stateful_example/` (old model, lab modes
`model` = today's `replies-only`, and `strict`).

## 1. A stateful router that carries only the forward direction (asymmetric routing)

**Scenario:** baseline. Check `b > a` (every service) and session 2 (`Hb > Ha`, login).
Forward path R3 -> R2 -> R1 crosses the stateful router R2; the replies take R1 -> R4 -> R3 and do
not cross it.

Found with the old model:

| | predicted (old rule) | observed, strict conntrack (3 runs) | observed, replies-only conntrack (3 runs) |
|---|---|---|---|
| `b > a:*` ok / must | true / true | false / false (16 of 16 source ports: `noanswer`) | true / true |
| session 2 ok / on-path | true / R1 R2 R3 | false / (none) | true / R1 R2 R3 |

**Why.** The old rule (`ensure_blocked`) blocked a stateful router only on the return path (when it
was not on the forward path); on the forward path it applied only the deny rules. A real stateful
firewall (`-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT`, `--ctstate INVALID -j DROP`)
that sees only the forward direction of a TCP connection sees the SYN (NEW, accepted, entry
SYN_SENT) but never the SYN-ACK, so the client's handshake ACK and every later client packet are
INVALID (conntrack: "ACK is invalid: we haven't seen a SYN/ACK yet") and dropped. The client's
`connect()` succeeds (the SYN-ACK came back via R4), but the server never completes the handshake
and never answers. So with real conntrack, a stateful router on exactly one of the two paths
breaks the session in *either* direction, not only when it is on the return path.

**Fixed in the model on 2026-11-29:** per connection, a connection takes one forward and one return
path and works only if every stateful router is on both paths or on neither (strict conntrack).
The model now predicts `b > a:*` false / false and session 2 false. Lab rerun with the fixed core
and the lab's new default `--conntrack strict` (`results/lab/stateful_example/baseline/`, 3 runs,
identical): `b > a:*` false / false (16 of 16 ports `noanswer`), session 2 not answered, **0
differences** (routes 12/12, reach ok 30/30, must 30/30, answers 39/39, management 6/6, sessions
3/3, on-path 3/3).

## 2. Stateful router plus ECMP: must-reach and on-path used the union of forward paths

**Scenario:** `cost R1 R2 1`. R1 then has two equal-cost paths to R3 (via R2 and via R4, cost 2
each); R3's replies to R1 go only via R2 (cost 2 against 6). Check `a > b` (every service) and
session 1 (`Ha > Hb`, http).

Found with the old model (lab in replies-only mode, 3 runs, identical):

| | predicted (old rule) | observed |
|---|---|---|
| `a > b:*` ok | true | true |
| `a > b:*` must | **true** | **false**: 6 to 9 of the 16 source ports answered (http 9, db 8, login 6, ssh 9, smb 9), 7 to 10 in the re-check with fresh ports; the others time out |
| session 1 on-path | **R1 R2 R3 R4** | **R1 R2 R3** (9 of 16 ports answered; R4 saw only the ports that failed) |

**Why.** `both()` computed the forward on-path set `fnodes` as the union of all permitted
equal-cost forward paths and then let a stateful router pass replies if it was in that union
(`rb[u] = ret[u] || (stateful[u] && !fnodes[u])`); `must()` over the return path used that `rb`.
Per connection, a stateful router passes replies only if *that connection's* forward packets
crossed it. A connection hashed onto the forward branch via R4 has its replies dropped at R2
(INVALID: R2 never saw the SYN). So "every equal-cost path works" (must) is false, and R4 is on the
forward path of no working session. `ok` (may) was right: connections hashed via R2 work.

**Fixed in the model on 2026-11-29:** must-reach and on-path are judged over forward/return path
pairs: must = every forward and every return path passes, none dead-ends, and all cross the same
stateful routers; on-path = routers on forward paths of working connections. The model now predicts
`a > b:*` ok true, must false, and on-path R1 R2 R3 for session 1; with the per-connection rule it
also predicts `b > a:*` ok true, must false (forward only via R2, replies via R2 or R4). Lab rerun
(`results/lab/stateful_example/cost_R1_R2_1/`, strict conntrack, 3 runs, identical): `a > b:*`
answered on 7 to 10 of 16 ports (may true, must false), `b > a:*` on 7 to 10 of 16 (the others
`noanswer`: replies via R4, so R2 drops the client's ACK), session 1 answered on 8 of 16 ports and
seen by R1 R2 R3, **0 differences** (routes 12/12, reach ok 30/30, must 30/30, answers 39/39,
management 6/6, sessions 3/3, on-path 3/3).

The event scenario `cost R1 R4 20` (R1 reaches R3 via R2, both directions cross R2) also has 0
differences in 3 identical runs (`results/lab/stateful_example/cost_R1_R4_20/`).
