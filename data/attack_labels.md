# MITRE ATT&CK labels of attack steps

`Analyzer::technique` (crates/ospfag/src/engine.rs) gives every attack step an ATT&CK (Enterprise)
technique; `ospfag analyze --json` writes it as the third field of each step. ATT&CK has no
technique for lying in a routing protocol, so the two routing steps get the nearest technique.

| Step of the model | Technique | Why |
|---|---|---|
| exploit a vulnerable service of a host in the DMZ or the Internet zone | T1190 Exploit Public-Facing Application | the host is reachable from outside |
| exploit a vulnerable service of any other host | T1210 Exploitation of Remote Services | lateral movement inside |
| take over a router (its weak management login) | T1078 Valid Accounts | the model's router weakness is a weak management credential |
| log in with a stolen password | T1078 Valid Accounts | |
| read a cleartext password on a path through a taken-over router | T1040 Network Sniffing | |
| routing lie (own-link cost, withdrawal, more-specific prefix) | T1557 Adversary-in-the-Middle | the lie draws traffic through the liar (nearest technique; none names routing protocols) |
| a taken-over router re-routes traffic out of another link | T1599 Network Boundary Bridging | traffic is moved around a filtering router |

Checked on 2026-11-30 against attack.mitre.org: each technique page
(`https://attack.mitre.org/techniques/<ID>/`) answered with the name above; the site's current
release was ATT&CK v20.1 (13 October 2026; `https://attack.mitre.org/resources/versions/`).

Checked again against MITRE's own data: `ospfag-ingest fetch` downloads the ATT&CK Enterprise v20.1
STIX bundle (mitre-attack/attack-stix-data at commit f59b03e, 55,277,605 bytes, SHA-256 in
`data/MANIFEST.md`), and `ospfag-ingest attack` asks the engine's `technique` for one step label of
each kind and requires every technique it gives to exist in the bundle with exactly that name, not
revoked and not deprecated. Result: 6 techniques, 0 disagree (`data/attack_check.md`).

ATT&CK terms of use: (c) 2026 The MITRE Corporation. This work is reproduced and distributed with
the permission of The MITRE Corporation.
