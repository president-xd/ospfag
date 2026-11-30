# ATT&CK techniques of the attack steps, checked against MITRE's STIX data

Written by `ospfag-ingest attack`. Data: `data/raw/mitre-attack/enterprise-attack-20.1_2026-11-30.json` (ATT&CK Enterprise, collection version 20.1, 55277605 bytes, SHA-256 `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5`, from https://raw.githubusercontent.com/mitre-attack/attack-stix-data/f59b03ecf828579d5f9e93683ce25b7e2e5fd9d7/enterprise-attack/enterprise-attack-20.1.json).

| Technique | Name given by the engine | Name in the STIX data | Revoked | Deprecated | Agrees | Step labels asked |
|---|---|---|---|---|---|---|
| T1040 | Network Sniffing | Network Sniffing | no | no | yes | read the login password of A->D at R1 |
| T1078 | Valid Accounts | Valid Accounts | no | no | yes | take over R1 (weak-password); log in to D (login) with the stolen password |
| T1190 | Exploit Public-Facing Application | Exploit Public-Facing Application | no | no | yes | exploit CVE-W on W (http) |
| T1210 | Exploitation of Remote Services | Exploitation of Remote Services | no | no | yes | exploit CVE-A on A (smb) |
| T1557 | Adversary-in-the-Middle | Adversary-in-the-Middle | no | no | yes | routing lie: R1: cost R1->R3 = 1; routing lie: R1: advertise more-specific prefix of dc |
| T1599 | Network Boundary Bridging | Network Boundary Bridging | no | no | yes | R1 re-routes A->D |

6 techniques, 0 disagree. The bundle has 867 techniques and sub-techniques.
