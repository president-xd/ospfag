# Real-topology networks

Built by `ospfag-ingest topology --seeds 1,2 --p-rule epss` from the raw files in `data/raw/` (see `data/MANIFEST.md`) and `data/vuln_catalog.json` (SHA-256 `24d59d1ae6bb1bb49de8364804d9a8aacbc976b63423425de0b8d4103829622d`). Same inputs and seed give the same bytes. Every file passed `ospfag-ingest check` (`ospfag::model::from_value` plus the Python reference checks, a connected router graph and unique prefixes).

## Networks

| Network | Dataset | Routers used | Routers in map | Links | Source | Map notes |
|---|---|---|---|---|---|---|
| AS1221 | rocketfuel | 104 | 104 | 151 | `data/raw/repetita/rf1221_real_hard_2026-11-28.graph` | directed_edges=302 |
| AS1239 | rocketfuel | 315 | 315 | 972 | `data/raw/repetita/rf1239_real_hard_2026-11-28.graph` | directed_edges=1944 |
| AS1755 | rocketfuel | 87 | 87 | 161 | `data/raw/repetita/rf1755_real_hard_2026-11-28.graph` | directed_edges=322 |
| AS3257 | rocketfuel | 161 | 161 | 328 | `data/raw/repetita/rf3257_real_hard_2026-11-28.graph` | directed_edges=656 |
| AS3967 | rocketfuel | 79 | 79 | 147 | `data/raw/repetita/rf3967_real_hard_2026-11-28.graph` | directed_edges=294 |
| AS6461 | rocketfuel | 138 | 138 | 372 | `data/raw/repetita/rf6461_real_hard_2026-11-28.graph` | directed_edges=744 |
| Abilene | zoo | 11 | 11 | 14 | `data/raw/topology-zoo/graphml_2026-11-28.tar.gz` (`graphml/Abilene.graphml`) | edges_in_file=14, median_cost=1042 |
| Aarnet | zoo | 19 | 19 | 24 | `data/raw/topology-zoo/graphml_2026-11-28.tar.gz` (`graphml/Aarnet.graphml`) | edges_in_file=24, median_cost=598 |
| AttMpls | zoo | 25 | 25 | 56 | `data/raw/topology-zoo/graphml_2026-11-28.tar.gz` (`graphml/AttMpls.graphml`) | edges_in_file=57, parallel_edges_merged=1, median_cost=739 |
| Geant2010 | zoo | 37 | 37 | 56 | `data/raw/topology-zoo/graphml_2026-11-28.tar.gz` (`graphml/Geant2010.graphml`) | edges_in_file=58, parallel_edges_merged=2, median_cost=530 |
| Bellcanada | zoo | 48 | 48 | 64 | `data/raw/topology-zoo/graphml_2026-11-28.tar.gz` (`graphml/Bellcanada.graphml`) | edges_in_file=65, parallel_edges_merged=1, median_cost=334 |
| Surfnet | zoo | 50 | 50 | 68 | `data/raw/topology-zoo/graphml_2026-11-28.tar.gz` (`graphml/Surfnet.graphml`) | edges_in_file=73, parallel_edges_merged=5, median_cost=29 |
| Uninett2010 | zoo | 74 | 74 | 101 | `data/raw/topology-zoo/graphml_2026-11-28.tar.gz` (`graphml/Uninett2010.graphml`) | edges_in_file=101, median_cost=59 |
| GtsCe | zoo | 149 | 149 | 193 | `data/raw/topology-zoo/graphml_2026-11-28.tar.gz` (`graphml/GtsCe.graphml`) | edges_in_file=193, nodes_without_coordinates=8, links_with_median_cost=17, median_cost=97 |
| Colt | zoo | 153 | 153 | 177 | `data/raw/topology-zoo/graphml_2026-11-28.tar.gz` (`graphml/Colt.graphml`) | edges_in_file=191, parallel_edges_merged=14, nodes_without_coordinates=4, links_with_median_cost=13, median_cost=115 |
| Cogentco | zoo | 197 | 197 | 243 | `data/raw/topology-zoo/graphml_2026-11-28.tar.gz` (`graphml/Cogentco.graphml`) | edges_in_file=245, parallel_edges_merged=2, nodes_without_coordinates=11, links_with_median_cost=31, median_cost=205 |

Routers used = largest connected component. Router ids are `R<node index in the source file>`; each router keeps the map's label.

## Cost rules

- **Rocketfuel:** Rocketfuel inferred link weights as given by REPETITA (one weight per direction), rounded to whole numbers and clipped to 1..65535. Parallel edges in one direction: the smallest weight. A pair with only one direction listed uses that weight both ways.
- **Topology Zoo:** cost = max(1, round(d)) clipped to 65535, where d is the great-circle distance in km between the two nodes' coordinates (haversine, R = 6371 km); the same cost in both directions. Links touching a node without coordinates (map junctions or external nodes) get the median of the network's distance costs. Parallel links are merged into one; self-loops are dropped.

Link prefixes: the n-th link (in order of router index) gets `10.255.<n/32>.<(n%32)*8>/29`.

## Enterprise parts (same rules as `src/ospfag/generate.py`)

- **Edge:** the Internet subnet `inet` (zone INET, attacker host `X`) and the `dmz` subnet sit on one router drawn from the top tenth by degree (at least 3 candidates). It always has a management weakness reachable from the DMZ.
- **Data centres:** 2 DC subnets on routers drawn from the far half of the network (hop count from the edge at least the median), 3 servers each with `db`, `login` (no CVE; it is reached with sniffed passwords) and `ssh`. The servers are the goals.
- **Offices:** round(routers/10), clamped to 4..16, office subnets on other routers, 3 workstations each with `smb`.
- **DMZ:** 3 web servers with `http`; the first is always vulnerable.
- **Vulnerabilities:** each service has a CVE with probability 0.4, drawn uniformly from that service's list in `data/vuln_catalog.json`; p is the catalogue's `p.epss` value.
- **Router weaknesses:** each router with probability 0.3 (and the edge router always): `weak-mgmt-<router>` with p uniform in [0.2, 0.6], management reachable from 1 or 2 of DMZ, OFFICE, INFRA.
- **Sessions:** 4 draws of a cleartext `login` session from an office workstation to a DC server (duplicates removed).
- **Filters**, three placements of the same 8 policy rules: `policy` (DC-bound rules on the DC routers, Internet and DMZ-to-office rules on the edge router), `planted` (as policy, but the DMZ-to-DC rules sit only on the edge router's cheapest neighbour, so a backup path skips them), `random` (each rule on one random router). The three placements of one seed differ only in their filters (random placement uses its own random stream).
- The random stream is SplitMix64 seeded with FNV-1a of `<dataset>/<network>/<seed>`, so the files are not byte-compatible with the Python maker, but follow the same rules.

## Files (96)

| File | Network | Filters | Seed | Routers | Links | Hosts | CVEs | Controllable routers | Filter rules | Sessions |
|---|---|---|---|---|---|---|---|---|---|---|
| `rf-AS1221_policy_s1.json` | AS1221 | policy | 1 | 104 | 151 | 40 | 21 | 29 | 15 | 4 |
| `rf-AS1221_policy_s2.json` | AS1221 | policy | 2 | 104 | 151 | 40 | 16 | 34 | 15 | 4 |
| `rf-AS1221_planted_s1.json` | AS1221 | planted | 1 | 104 | 151 | 40 | 21 | 29 | 12 | 4 |
| `rf-AS1221_planted_s2.json` | AS1221 | planted | 2 | 104 | 151 | 40 | 16 | 34 | 12 | 4 |
| `rf-AS1221_random_s1.json` | AS1221 | random | 1 | 104 | 151 | 40 | 21 | 29 | 8 | 4 |
| `rf-AS1221_random_s2.json` | AS1221 | random | 2 | 104 | 151 | 40 | 16 | 34 | 8 | 4 |
| `rf-AS1239_policy_s1.json` | AS1239 | policy | 1 | 315 | 972 | 58 | 31 | 106 | 15 | 4 |
| `rf-AS1239_policy_s2.json` | AS1239 | policy | 2 | 315 | 972 | 58 | 31 | 100 | 15 | 4 |
| `rf-AS1239_planted_s1.json` | AS1239 | planted | 1 | 315 | 972 | 58 | 31 | 106 | 12 | 4 |
| `rf-AS1239_planted_s2.json` | AS1239 | planted | 2 | 315 | 972 | 58 | 31 | 100 | 12 | 4 |
| `rf-AS1239_random_s1.json` | AS1239 | random | 1 | 315 | 972 | 58 | 31 | 106 | 8 | 4 |
| `rf-AS1239_random_s2.json` | AS1239 | random | 2 | 315 | 972 | 58 | 31 | 100 | 8 | 4 |
| `rf-AS1755_policy_s1.json` | AS1755 | policy | 1 | 87 | 161 | 37 | 17 | 23 | 15 | 4 |
| `rf-AS1755_policy_s2.json` | AS1755 | policy | 2 | 87 | 161 | 37 | 20 | 24 | 15 | 4 |
| `rf-AS1755_planted_s1.json` | AS1755 | planted | 1 | 87 | 161 | 37 | 17 | 23 | 12 | 4 |
| `rf-AS1755_planted_s2.json` | AS1755 | planted | 2 | 87 | 161 | 37 | 20 | 24 | 12 | 4 |
| `rf-AS1755_random_s1.json` | AS1755 | random | 1 | 87 | 161 | 37 | 17 | 23 | 8 | 4 |
| `rf-AS1755_random_s2.json` | AS1755 | random | 2 | 87 | 161 | 37 | 20 | 24 | 8 | 4 |
| `rf-AS3257_policy_s1.json` | AS3257 | policy | 1 | 161 | 328 | 58 | 32 | 44 | 15 | 4 |
| `rf-AS3257_policy_s2.json` | AS3257 | policy | 2 | 161 | 328 | 58 | 27 | 54 | 15 | 3 |
| `rf-AS3257_planted_s1.json` | AS3257 | planted | 1 | 161 | 328 | 58 | 32 | 44 | 12 | 4 |
| `rf-AS3257_planted_s2.json` | AS3257 | planted | 2 | 161 | 328 | 58 | 27 | 54 | 12 | 3 |
| `rf-AS3257_random_s1.json` | AS3257 | random | 1 | 161 | 328 | 58 | 32 | 44 | 8 | 4 |
| `rf-AS3257_random_s2.json` | AS3257 | random | 2 | 161 | 328 | 58 | 27 | 54 | 8 | 3 |
| `rf-AS3967_policy_s1.json` | AS3967 | policy | 1 | 79 | 147 | 34 | 19 | 27 | 15 | 4 |
| `rf-AS3967_policy_s2.json` | AS3967 | policy | 2 | 79 | 147 | 34 | 15 | 32 | 15 | 4 |
| `rf-AS3967_planted_s1.json` | AS3967 | planted | 1 | 79 | 147 | 34 | 19 | 27 | 12 | 4 |
| `rf-AS3967_planted_s2.json` | AS3967 | planted | 2 | 79 | 147 | 34 | 15 | 32 | 12 | 4 |
| `rf-AS3967_random_s1.json` | AS3967 | random | 1 | 79 | 147 | 34 | 19 | 27 | 8 | 4 |
| `rf-AS3967_random_s2.json` | AS3967 | random | 2 | 79 | 147 | 34 | 15 | 32 | 8 | 4 |
| `rf-AS6461_policy_s1.json` | AS6461 | policy | 1 | 138 | 372 | 52 | 22 | 43 | 15 | 4 |
| `rf-AS6461_policy_s2.json` | AS6461 | policy | 2 | 138 | 372 | 52 | 22 | 46 | 15 | 4 |
| `rf-AS6461_planted_s1.json` | AS6461 | planted | 1 | 138 | 372 | 52 | 22 | 43 | 12 | 4 |
| `rf-AS6461_planted_s2.json` | AS6461 | planted | 2 | 138 | 372 | 52 | 22 | 46 | 12 | 4 |
| `rf-AS6461_random_s1.json` | AS6461 | random | 1 | 138 | 372 | 52 | 22 | 43 | 8 | 4 |
| `rf-AS6461_random_s2.json` | AS6461 | random | 2 | 138 | 372 | 52 | 22 | 46 | 8 | 4 |
| `zoo-Abilene_policy_s1.json` | Abilene | policy | 1 | 11 | 14 | 22 | 12 | 5 | 15 | 4 |
| `zoo-Abilene_policy_s2.json` | Abilene | policy | 2 | 11 | 14 | 22 | 13 | 6 | 15 | 4 |
| `zoo-Abilene_planted_s1.json` | Abilene | planted | 1 | 11 | 14 | 22 | 12 | 5 | 12 | 4 |
| `zoo-Abilene_planted_s2.json` | Abilene | planted | 2 | 11 | 14 | 22 | 13 | 6 | 12 | 4 |
| `zoo-Abilene_random_s1.json` | Abilene | random | 1 | 11 | 14 | 22 | 12 | 5 | 8 | 4 |
| `zoo-Abilene_random_s2.json` | Abilene | random | 2 | 11 | 14 | 22 | 13 | 6 | 8 | 4 |
| `zoo-Aarnet_policy_s1.json` | Aarnet | policy | 1 | 19 | 24 | 22 | 9 | 4 | 15 | 4 |
| `zoo-Aarnet_policy_s2.json` | Aarnet | policy | 2 | 19 | 24 | 22 | 12 | 8 | 15 | 4 |
| `zoo-Aarnet_planted_s1.json` | Aarnet | planted | 1 | 19 | 24 | 22 | 9 | 4 | 12 | 4 |
| `zoo-Aarnet_planted_s2.json` | Aarnet | planted | 2 | 19 | 24 | 22 | 12 | 8 | 12 | 4 |
| `zoo-Aarnet_random_s1.json` | Aarnet | random | 1 | 19 | 24 | 22 | 9 | 4 | 8 | 4 |
| `zoo-Aarnet_random_s2.json` | Aarnet | random | 2 | 19 | 24 | 22 | 12 | 8 | 8 | 4 |
| `zoo-AttMpls_policy_s1.json` | AttMpls | policy | 1 | 25 | 56 | 22 | 16 | 6 | 15 | 4 |
| `zoo-AttMpls_policy_s2.json` | AttMpls | policy | 2 | 25 | 56 | 22 | 10 | 8 | 15 | 4 |
| `zoo-AttMpls_planted_s1.json` | AttMpls | planted | 1 | 25 | 56 | 22 | 16 | 6 | 12 | 4 |
| `zoo-AttMpls_planted_s2.json` | AttMpls | planted | 2 | 25 | 56 | 22 | 10 | 8 | 12 | 4 |
| `zoo-AttMpls_random_s1.json` | AttMpls | random | 1 | 25 | 56 | 22 | 16 | 6 | 8 | 4 |
| `zoo-AttMpls_random_s2.json` | AttMpls | random | 2 | 25 | 56 | 22 | 10 | 8 | 8 | 4 |
| `zoo-Geant2010_policy_s1.json` | Geant2010 | policy | 1 | 37 | 56 | 22 | 10 | 15 | 15 | 4 |
| `zoo-Geant2010_policy_s2.json` | Geant2010 | policy | 2 | 37 | 56 | 22 | 14 | 8 | 15 | 4 |
| `zoo-Geant2010_planted_s1.json` | Geant2010 | planted | 1 | 37 | 56 | 22 | 10 | 15 | 12 | 4 |
| `zoo-Geant2010_planted_s2.json` | Geant2010 | planted | 2 | 37 | 56 | 22 | 14 | 8 | 12 | 4 |
| `zoo-Geant2010_random_s1.json` | Geant2010 | random | 1 | 37 | 56 | 22 | 10 | 15 | 8 | 4 |
| `zoo-Geant2010_random_s2.json` | Geant2010 | random | 2 | 37 | 56 | 22 | 14 | 8 | 8 | 4 |
| `zoo-Bellcanada_policy_s1.json` | Bellcanada | policy | 1 | 48 | 64 | 25 | 13 | 16 | 15 | 4 |
| `zoo-Bellcanada_policy_s2.json` | Bellcanada | policy | 2 | 48 | 64 | 25 | 11 | 18 | 15 | 4 |
| `zoo-Bellcanada_planted_s1.json` | Bellcanada | planted | 1 | 48 | 64 | 25 | 13 | 16 | 12 | 4 |
| `zoo-Bellcanada_planted_s2.json` | Bellcanada | planted | 2 | 48 | 64 | 25 | 11 | 18 | 12 | 4 |
| `zoo-Bellcanada_random_s1.json` | Bellcanada | random | 1 | 48 | 64 | 25 | 13 | 16 | 8 | 4 |
| `zoo-Bellcanada_random_s2.json` | Bellcanada | random | 2 | 48 | 64 | 25 | 11 | 18 | 8 | 4 |
| `zoo-Surfnet_policy_s1.json` | Surfnet | policy | 1 | 50 | 68 | 25 | 13 | 21 | 15 | 4 |
| `zoo-Surfnet_policy_s2.json` | Surfnet | policy | 2 | 50 | 68 | 25 | 8 | 12 | 15 | 4 |
| `zoo-Surfnet_planted_s1.json` | Surfnet | planted | 1 | 50 | 68 | 25 | 13 | 21 | 12 | 4 |
| `zoo-Surfnet_planted_s2.json` | Surfnet | planted | 2 | 50 | 68 | 25 | 8 | 12 | 12 | 4 |
| `zoo-Surfnet_random_s1.json` | Surfnet | random | 1 | 50 | 68 | 25 | 13 | 21 | 8 | 4 |
| `zoo-Surfnet_random_s2.json` | Surfnet | random | 2 | 50 | 68 | 25 | 8 | 12 | 8 | 4 |
| `zoo-Uninett2010_policy_s1.json` | Uninett2010 | policy | 1 | 74 | 101 | 31 | 18 | 19 | 15 | 4 |
| `zoo-Uninett2010_policy_s2.json` | Uninett2010 | policy | 2 | 74 | 101 | 31 | 15 | 24 | 15 | 4 |
| `zoo-Uninett2010_planted_s1.json` | Uninett2010 | planted | 1 | 74 | 101 | 31 | 18 | 19 | 12 | 4 |
| `zoo-Uninett2010_planted_s2.json` | Uninett2010 | planted | 2 | 74 | 101 | 31 | 15 | 24 | 12 | 4 |
| `zoo-Uninett2010_random_s1.json` | Uninett2010 | random | 1 | 74 | 101 | 31 | 18 | 19 | 8 | 4 |
| `zoo-Uninett2010_random_s2.json` | Uninett2010 | random | 2 | 74 | 101 | 31 | 15 | 24 | 8 | 4 |
| `zoo-GtsCe_policy_s1.json` | GtsCe | policy | 1 | 149 | 193 | 55 | 17 | 37 | 15 | 4 |
| `zoo-GtsCe_policy_s2.json` | GtsCe | policy | 2 | 149 | 193 | 55 | 29 | 35 | 15 | 4 |
| `zoo-GtsCe_planted_s1.json` | GtsCe | planted | 1 | 149 | 193 | 55 | 17 | 37 | 12 | 4 |
| `zoo-GtsCe_planted_s2.json` | GtsCe | planted | 2 | 149 | 193 | 55 | 29 | 35 | 12 | 4 |
| `zoo-GtsCe_random_s1.json` | GtsCe | random | 1 | 149 | 193 | 55 | 17 | 37 | 8 | 4 |
| `zoo-GtsCe_random_s2.json` | GtsCe | random | 2 | 149 | 193 | 55 | 29 | 35 | 8 | 4 |
| `zoo-Colt_policy_s1.json` | Colt | policy | 1 | 153 | 177 | 55 | 25 | 50 | 15 | 4 |
| `zoo-Colt_policy_s2.json` | Colt | policy | 2 | 153 | 177 | 55 | 24 | 42 | 15 | 4 |
| `zoo-Colt_planted_s1.json` | Colt | planted | 1 | 153 | 177 | 55 | 25 | 50 | 12 | 4 |
| `zoo-Colt_planted_s2.json` | Colt | planted | 2 | 153 | 177 | 55 | 24 | 42 | 12 | 4 |
| `zoo-Colt_random_s1.json` | Colt | random | 1 | 153 | 177 | 55 | 25 | 50 | 8 | 4 |
| `zoo-Colt_random_s2.json` | Colt | random | 2 | 153 | 177 | 55 | 24 | 42 | 8 | 4 |
| `zoo-Cogentco_policy_s1.json` | Cogentco | policy | 1 | 197 | 243 | 58 | 22 | 56 | 15 | 4 |
| `zoo-Cogentco_policy_s2.json` | Cogentco | policy | 2 | 197 | 243 | 58 | 27 | 62 | 15 | 4 |
| `zoo-Cogentco_planted_s1.json` | Cogentco | planted | 1 | 197 | 243 | 58 | 22 | 56 | 12 | 4 |
| `zoo-Cogentco_planted_s2.json` | Cogentco | planted | 2 | 197 | 243 | 58 | 27 | 62 | 12 | 4 |
| `zoo-Cogentco_random_s1.json` | Cogentco | random | 1 | 197 | 243 | 58 | 22 | 56 | 8 | 4 |
| `zoo-Cogentco_random_s2.json` | Cogentco | random | 2 | 197 | 243 | 58 | 27 | 62 | 8 | 4 |
