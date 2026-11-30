# ospfag-ingest: real maps and real vulnerabilities

This program builds network files for `ospfag` from real router maps and real vulnerability data,
and checks the ATT&CK labels against MITRE's data.

1. `fetch` downloads the sources and records where every file came from, with its SHA-256.
2. `vulns` picks real CVEs for each kind of service.
3. `topology` turns the real router maps into network files, with company parts attached.
4. `versions` gives the services of a network the CVEs of their exact product and version.
5. `synthetic` makes networks on synthetic router graphs (four textbook graph models).
6. `attack` checks the ATT&CK technique of every kind of attack step against MITRE's data.

## Build and run (from the project root)

```powershell
$env:CARGO_TARGET_DIR="target/ingest"; cargo build --release -p ospfag-ingest
```

```powershell
.\target\ingest\release\ospfag-ingest.exe fetch
.\target\ingest\release\ospfag-ingest.exe vulns
.\target\ingest\release\ospfag-ingest.exe topology
.\target\ingest\release\ospfag-ingest.exe check inputs\real\rf-AS1221_policy_s1.json
```

`all` runs `fetch`, `vulns` and `topology` in turn. Every command takes `--root DIR` if you are not in the project root.

| Command | Options | Writes |
|---|---|---|
| `fetch` | `--refresh` (new snapshot of the live feeds), `--nvd-from Y`, `--nvd-to Y` (default 2002..2026, every NVD 2.0 yearly feed), `--only KEYPREFIX` | `data/raw/<source>/*`, `data/manifest.json`, `data/MANIFEST.md` |
| `vulns` | `--per-service N` (default 20) | `data/vuln_catalog.json` |
| `topology` | `--seeds 1,2` (default), `--p-rule epss\|cvss` (default `epss`), `--out DIR` (default `inputs/real`) | `inputs/real/*.json`, `inputs/real/INDEX.md` |
| `check` | `FILE...` | nothing; one line per file |
| `versions` | `NET.json --out OUT.json`, `--p-rule epss\|cvss` (default `epss`) | the network with the CVEs of each service's product and version |
| `synthetic` | `--sizes 50,100,200`, `--graphs 1,2`, `--out DIR` (default `inputs/synthetic`) | `inputs/synthetic/*.json`, `inputs/synthetic/INDEX.md` |
| `attack` | none (needs the ATT&CK file from `fetch`) | `data/attack_check.md` |

HTTP downloads use the system `curl.exe` (Windows 11 ships one with Schannel TLS). A Rust TLS stack would need a C compiler (ring) or `dlltool` (windows-sys 0.61 via schannel), and the default `windows-gnu` toolchain here has neither.

## Sources and licences

| Source | What | Files | Licence / terms |
|---|---|---|---|
| REPETITA (`svissicchio/Repetita`, pinned commit) | the 6 Rocketfuel ISP maps with inferred OSPF weights (`data/2016RocketFuelUCL/rf*_real_hard.graph`) and the README | `data/raw/repetita/` | README says Apache 2.0 (no LICENSE file at that commit). Rocketfuel: cite Spring et al. (SIGCOMM 2002); weights: Mahajan et al. (IMW 2002); REPETITA: Gay, Schaus, Vissicchio (arXiv:1710.08665). |
| Internet Topology Zoo (`mroughan/InternetTopologyZoo`, pinned commit) | `graphml.tar.gz` (all 261 maps) and `LICENSE` | `data/raw/topology-zoo/` | CC BY 4.0. Cite Knight et al., IEEE JSAC 29(9), 2011. |
| CISA KEV | `known_exploited_vulnerabilities.json` | `data/raw/kev/` | CC0 1.0 (as stated by CISA in cisagov/kev-data); no endorsement implied. |
| FIRST / Empirical Security EPSS | daily `epss_scores-<date>.csv.gz` | `data/raw/epss/` | Free, no registration; no explicit licence stated. Cite Jacobs et al., EPSS. |
| MITRE ATT&CK (`mitre-attack/attack-stix-data`, pinned commit) | `enterprise-attack-20.1.json`, the ATT&CK Enterprise v20.1 STIX bundle | `data/raw/mitre-attack/` | MITRE's terms of use: free to use with MITRE's copyright notice. |
| NVD CVE JSON 2.0 feeds | `nvdcve-2.0-<year>.json.gz` and `.meta` for 2002 to 2026 | `data/raw/nvd/` | US Government work. "This product uses data from the NVD API but is not endorsed or certified by the NVD." |

The UW Rocketfuel site was not used (REPETITA has the weighted maps). No other source is downloaded.

### Provenance and reproducibility

- Raw files are named `<name>_<UTC download date>.<ext>` and are never edited. `data/manifest.json` (machine-readable) and `data/MANIFEST.md` give the URL, the URL after redirects, the download time, the size and the SHA-256 of each.
- A rerun of `fetch` checks every recorded file against its hash and downloads only what is missing. The GitHub sources are pinned to commits, so they come back byte for byte. EPSS is re-downloaded from its dated URL, which does not change.
- KEV and the NVD feeds are live and change daily. If one of them is missing and the new download differs, it is kept as a new dated snapshot and the manifest says so. `--refresh` takes new snapshots on purpose; old files and records stay.
- `fetch` compares each NVD feed's size with its `.meta` file; `vulns` also checks the SHA-256 and size of the decompressed feed against `.meta`.
- `vulns` and `topology` read only files recorded in the manifest, check their hashes first, and record the hashes of their inputs in their outputs. Neither writes a timestamp, so the same inputs give the same bytes.

## `vulns`: the CVE catalogue

For each service of the model's catalogue (`http`, `db`, `login`, `ssh`, `smb`; `mgmt` is the router service and has its own weaknesses), a CVE is a candidate if:

1. **Product.** One of its vulnerable NVD CPE entries names a product that offers the service, and its description names the product (this drops CVEs that NVD lists under a product only because it bundles a library, such as OpenSSL or curl under Oracle MySQL):
   - `http`: Apache HTTP Server, nginx, Microsoft IIS, and Windows HTTP.sys (Windows CPE plus "HTTP Protocol Stack" in the description);
   - `db`: PostgreSQL, MySQL, MariaDB, Microsoft SQL Server, Oracle Database (client programs, installers, psql, pg_dump and connectors are excluded);
   - `login` (the model's cleartext login on TCP 23): telnet services (a CPE product containing "telnet", or "telnetd", "telnet server", "telnet service" or "telnet daemon" in the description);
   - `ssh`: OpenSSH server (ssh-agent, ssh-add, scp and client-only bugs are excluded);
   - `smb`: Samba (Kerberos, Netlogon and KDC bugs are excluded) and Windows SMB (Windows CPE plus "SMB" or "Server Message Block" in the description; SMB client bugs are excluded).
2. **Filters.** CVSS v3.1, v3.0 or v4.0 metric (NVD Primary preferred; v3.1 before v3.0 before v4.0); attack vector NETWORK; no privileges and no user interaction (the model's exploit step needs only network reach); confidentiality and integrity impact HIGH (the step gives control of the host); an EPSS score exists.
3. **Ranking.** In KEV first, then by EPSS, then CVSS base score, then id. Up to 20 per service are listed.

In the 2026-11-28 snapshot of all 25 yearly feeds (2002 to 2026) this gives (matched a product, eligible, in KEV, listed): `http` 543, 55, 7, 20; `db` 2498, 14, 0, 14; `login` 312, 98, 1, 20; `ssh` 69, 7, 1, 7; `smb` 318, 17, 2, 17. (With the 2018 to 2026 feeds only, eligible were 44, 8, 85, 2 and 10.) The filters are strict on purpose, so `ssh` and `db` are short: almost all OpenSSH and database CVEs need credentials or user interaction, are client-side, or only crash the service.

Each listed CVE has: id, product, publication date, CVSS version, base score, vector, attack complexity and exploitability sub-score, EPSS score, percentile and date, the KEV flag and date added, a short summary, and `p` under both rules. `counts` in the file says, per service, how many CVEs matched a product, how many each filter removed, how many were eligible (and in KEV), and how many were listed.

### The two p rules (the model needs 0 < p <= 1)

- **`epss` (default):** `p = EPSS score` as published (5 decimals; the smallest score in the snapshot is 0.00052, so p > 0).
- **`cvss`:** `p = min(1, ES / 3.9)`, rounded to 4 decimals. ES is the CVSS v3.x exploitability sub-score, 8.22 x AV x AC x PR x UI, whose maximum is 3.887 (shown as 3.9). NVD's value is used for v3.x. For a CVE with only v4.0, ES is computed from its AV, AC, PR and UI with the v3.1 weights (UI:P and UI:A count as UI:R; AT is ignored) and rounded up to one decimal. With the catalogue filters (AV:N, PR:N, UI:N), this gives p = 1.0 for AC:L and 0.5641 for AC:H.

### Caveat on EPSS

EPSS is the probability that exploitation activity against a CVE is seen in the wild in the next 30 days, across the whole Internet. It is not the probability that one attacker's attempt against one reachable service succeeds, which is what the model's p means. It mixes attacker interest and exploit availability with ease of exploitation, it is low for unfashionable but easy bugs, and it changes daily. CVSS exploitability is closer in meaning (how hard one attempt is) but coarse: under our filters it only separates easy from hard exploits, and it ignores whether a working exploit exists. Use either rule as a ranking signal, report results under both, and do not read absolute attack probabilities from them.

## `versions`: CVEs of a known product and version

A host service may name its software and version, as an NVD CPE vendor and product:

```json
{"name": "ssh", "product": "openbsd:openssh", "version": "8.5p1"}
```

`vulns` also writes `data/vuln_versions.json`: every CVE that passes the catalogue filters (not only the 20 listed per service), with the version ranges of its vulnerable CPE entries for the matched product (an exact version, with the CPE update part appended, for example `7.2` plus `p2`, or start and end bounds, including or excluding). `versions NET.json --out OUT.json` gives every service that has both `product` and `version` the eligible CVEs whose vendor:product is that product and whose range includes that version. The attacker uses the best of them, so the service gets the one with the highest p under the chosen rule (ties: in KEV first, then CVE id); a service whose version no eligible CVE covers gets no vulnerability. Services without product and version are left as they are. The analysis itself reads only `vuln`.

Versions are compared piece by piece: numbers as numbers, letters as text, other characters only separate pieces (`7.2` < `7.2p1` < `7.2p2` < `7.10`). A CPE version of `*` with no bounds, or `-` (a product without versions, such as device firmware), covers every version. An entry that needs a second product (an AND node, for example an application on a given operating system) is matched on its vulnerable product alone, which can only add CVEs.

`inputs/versions_example.json` is a generated company network whose services name real products and versions; `inputs/versions_example_cves.json` is the result (2026-11-28 snapshot, EPSS rule). For example, Apache httpd 2.4.49 gets CVE-2021-41773 (in KEV) out of 20 eligible CVEs, Samba 4.5.9 and 3.6.25 get CVE-2017-7494 (SambaCry, in KEV), OpenSSH 8.5p1 has 2 eligible CVEs, and PostgreSQL 16.4 and MariaDB 10.5.8 have none, so those services get no vulnerability:

```powershell
.\target\ingest\release\ospfag-ingest.exe versions inputs\versions_example.json --out inputs\versions_example_cves.json
```

## `topology`: real-topology networks

Maps used:

- **Rocketfuel (REPETITA), all 6:** AS1221, AS1239, AS1755, AS3257, AS3967, AS6461. Costs: the inferred weights as given, one per direction, rounded and clipped to 1..65535. If a direction is listed twice, the smaller weight is used; if only one direction is listed, it is used both ways.
- **Topology Zoo, 10 IP-layer maps from 11 to 197 routers:** Abilene, Aarnet, AttMpls, Geant2010, Bellcanada, Surfnet, Uninett2010, GtsCe, Colt, Cogentco. The Zoo has no weights, so cost = max(1, round(great-circle distance in km)), the same both ways. Links that touch a node without coordinates (map junctions or external nodes) get the network's median cost. Parallel links are merged and self-loops dropped.

Routers are the map nodes (largest connected component; id `R<node index in the file>`, with the map's label), and links are the map edges, one per router pair with a cost in each direction. The n-th link gets the prefix `10.255.<n/32>.<(n%32)*8>/29`.

The enterprise parts follow the rules of the network maker (first written in Python as `src/ospfag/generate.py`, now `crates/ospfag/src/generate.rs`; the Python version was deleted on 2026-11-29, and the `generator` field in the files keeps its old name) and are drawn from the seed:

- The Internet subnet with the attacker `X`, and the DMZ, are on an edge router drawn from the top tenth by degree. The edge router always has a management weakness.
- 2 data-centre subnets are in the far half of the network from the edge.
- round(routers/10) office subnets (4 to 16) are elsewhere.
- Hosts and services are as in the maker. Each service has a CVE with probability 0.4, drawn uniformly from the catalogue, with p from the chosen rule. `login` has no CVE: it is reached with sniffed passwords, as in the maker.
- 30% of routers have management weaknesses (p in [0.2, 0.6]).
- There are 4 cleartext admin sessions from office workstations to DC servers.
- The goals are the DC servers.
- Filters use the maker's 8 policy rules in three placements: `policy`, `planted` (the DMZ-to-DC rules sit only on the edge router's cheapest neighbour) and `random`. The three placements of one seed differ only in their filters.

Each file has a `source` block with the map file, its SHA-256, the cost rule, map-cleaning counts, the seed, the placement, the p rule and the catalogue's SHA-256. The random stream is SplitMix64 seeded from FNV-1a of `<dataset>/<network>/<seed>`, so the same seed gives the same bytes. The files follow the maker's rules but are not byte-compatible with the Python maker.

Each file is checked before it is written. `check` uses `ospfag::model::from_value` plus the remaining checks of the Python `from_dict`, and also requires a connected router graph and unique prefixes. The files also pass the core `target\release\ospfag.exe validate`. `inputs/real/INDEX.md` lists every file with its counts.

## `synthetic`: networks on synthetic router graphs

`ospfag-ingest synthetic [--sizes 50,100,200] [--graphs 1,2] [--out DIR]` writes `inputs/synthetic/`:
router graphs of four kinds, each with the enterprise parts of the real-topology networks (the same
`build` as `topology`, filters `planted`, seed 1), and an `INDEX.md`:

- `ba`: Barabasi-Albert preferential attachment, m = 2 (power-law degrees);
- `hk`: Holme-Kim, m = 2 with triad formation p = 0.5 (power-law degrees with clustering);
- `grid`: a square grid mesh of about n routers;
- `er`: Erdos-Renyi G(n, p) with mean degree 4, largest connected component.

Link costs are whole numbers drawn uniformly from 1..20, the same in both directions. The same
arguments give the same bytes. `ospfag-exp realmaps --inputs inputs/synthetic --out synthetic` runs
the real-map measurement on them (`results/synthetic/`).

## `attack`: the ATT&CK techniques against MITRE's data

`fetch` also downloads the ATT&CK Enterprise v20.1 STIX bundle (key `attack/enterprise-20.1`,
mitre-attack/attack-stix-data pinned to commit f59b03e, about 55 MB). `ospfag-ingest attack` asks
the engine's `Analyzer::technique` for one step label of each kind (exploit in the DMZ and inside,
router take-over, login, password read, own-link and prefix lie, re-route) on the worked example and
requires each technique it gives to exist in the bundle with exactly that name, neither revoked nor
deprecated. It writes `data/attack_check.md` (last run: 6 techniques, 0 disagree) and fails if one
disagrees.

## Known limits

- The maps are old: Rocketfuel is from 2002 and the Zoo maps are from about 2010. Rocketfuel weights are inferred, not configured. Zoo costs are a distance proxy.
- Rocketfuel maps are measured router-level ISP backbones, not enterprise networks. The DMZ, data centres, offices, filters and weaknesses are synthetic, placed by rule.
- All six REPETITA Rocketfuel maps list both directions of every link with equal weights, so `cost_ab = cost_ba` everywhere.
- Zoo junction nodes (`hyperedge` nodes, label "None") are kept as routers. In GtsCe, Colt and Cogentco, 8, 4 and 11 nodes have no coordinates, and 17, 13 and 31 links get the median cost. The `login` catalogue is mostly embedded-device telnet bugs; the generated networks do not use it (see above).
- The product rules use keywords. They are explicit and reproducible, but not a full software inventory: some CVEs are missed and a few loose fits remain (for example, mod_proxy SSRF bugs count under `http` because NVD rates them C:H/I:H).
- Every NVD 2.0 yearly feed (2002 to 2026) is read. SambaCry (CVE-2017-7494) is listed. EternalBlue (CVE-2017-0144) is not: NVD's primary CVSS 3.1 vector for it says `PR:L` (low privileges required), and the catalogue keeps only `PR:N`. The filter follows NVD's rating even where it is debatable.
- In the catalogue and in `topology`, matching is by product (the CPE vendor and product, checked against the description), not by version: those networks give services, not software versions, so a CVE stands for "a typical remotely exploitable bug of this service". A network whose services name their product and version gets version-exact CVEs from `versions` (above); the generated and real-map networks do not have real software inventories.
