# Novelty search: full-text searches for the gap claim (2026-11-30)

The research-gap report that this project follows (version 2, Sections 4.1 and 7.1; not part of this repository)
asked for full-text searches of IEEE Xplore and the ACM Digital Library before the claim "no
published attack-path analysis computes reachability from OSPF routing state, treats router
take-over and OSPF lies as attack steps, and updates attack costs incrementally with a proven
bound" may be made, and for two full texts to be read. This file records what was searched, what
was found, and what could not be done.

## IEEE Xplore (full text and metadata), searched 2026-11-30

Searched through the IEEE Xplore site's own search, field "Full Text & Metadata", no sign-in.

| Query | Results |
|---|---|
| "attack graph" AND OSPF | 17 |
| "attack graph" AND BGP | 33 |
| "attack graph" AND "routing protocol" | 57 |
| "attack graph" AND "link state" | 16 |
| "attack graph" AND "routing table" | 47 |
| "attack path" AND OSPF | 29 |
| "attack graph" AND "router compromise" | 0 |
| "attack graph" AND "Ramalingam" | 0 |

Every title was read; the abstracts of the twelve that could plausibly combine attack graphs with
routing were read (article numbers 7795462, 6457810, 7087377, 11360426, 9845335, 11508774,
11644182, 9792263, 11345366, 11653275, 6362800, 8732908). None computes host reachability from
OSPF routing state inside an attack graph, treats router take-over or OSPF lies as attack steps, or
updates attack costs incrementally. The hits mention the words in passing (surveys, traceback, SDN
controllers, power communication networks, wireless and RPL routing attacks, an SDN space-network
testbed, LLM-based configuration compliance, cloud failure domains), or model BGP attacks with
Petri nets or attack trees without host attack paths ("Cyber-attack for BGP systems using CoPNet
model", 2012). The closest remains Acosta, Padilla and Homer, MILCOM 2016 (7795462), already in
the report.

## ACM Digital Library: not searched

`https://dl.acm.org/action/doSearch?AllField=...` answered the automated browser with a bot check
(HTTP 403, "Performing security verification") that did not clear on its own. It was not bypassed.
The ACM full-text search must still be run by a person in a normal browser.

## Complement: OpenAlex full-text search (works with indexed full text), 2026-11-30

`api.openalex.org/works?filter=fulltext.search:...`: "attack graph" with OSPF 36 works, with
"routing protocol" 256, with "link-state" 27, with "LSA" 31, with "router compromise" 3. Titles were
read; abstracts were read for the five that could be close. New relevant prior work found:

- **Speicher, Steinmetz, Künnemann, Simeonovski, Pellegrino, Hoffmann, Backes, "Formally Reasoning
  about the Cost and Efficacy of Securing the Email Infrastructure", IEEE EuroS&P 2018**
  (doi:10.1109/eurosp.2018.00014), and **Di Tizio, Speicher, Simeonovski, Backes, Stock, Künnemann,
  "Pareto-optimal Defenses for the Web Infrastructure: Theory and Practice", ACM TOPS 2023**
  (doi:10.1145/3567595). Their abstracts describe an infrastructure attacker "that includes
  routing, name resolution and application level weaknesses" and a planning analysis (Stackelberg
  planning) of which mitigations to deploy, at Internet scale (countries, providers, the Alexa top
  5k). So routing does appear as part of an attacker model there. From the abstracts it is
  Internet-scale infrastructure (who is on the path), not an enterprise's intra-domain OSPF state,
  not host exploit chains ending at a router taken over by earlier steps, and not incremental updates
  with a bound. The full texts could not be opened here (the open copy on core.ac.uk answered with a
  bot check), so exactly how they model routing must be read before submission, and the paper must
  cite and contrast them.
- Heimdall (NDSS 2025, doi:10.14722/ndss.2025.230043): risk of outsourced network management
  (for example routing changes by contractors), a dependency graph and a reference monitor; no
  exploit chains.
- Di Tizio et al. and Speicher et al. aside, the hits mention OSPF or link state in passing (SDN,
  RPL and MANET routing attacks, traceback, surveys, P²CySeMoL's network module).
- Herttuainen, Kuikka, Kaski, arXiv 2507.00637 (2025, rev. 2026), which cites the attack-graph line,
  joins attack graphs with network topology as connection probabilities; its full text never
  mentions OSPF, and routing only as one reading of a probability.

## Full texts the report asked to read

| Work | Status |
|---|---|
| Acosta, Padilla, Homer, "Augmenting attack graphs to represent data link and network layer vulnerabilities", MILCOM 2016 (doi:10.1109/MILCOM.2016.7795462) | Closed access (OpenAlex: no repository copy); not read. Its abstract (IEEE Xplore): MulVAL extended with network-layer misconfigurations that enable traffic hijacking. |
| Tsadikovich, Levner, "Integrating attack-defense graphs with online control to enhance cybersecurity of smart university campuses", Control Engineering Practice 173:107006, 2026 | Closed access (OpenAlex: no repository copy, no abstract indexed); not read. |
| Levner, Tsadikovich, Algorithms 17(11):504, 2024 | Open access; read (Section 3, Algorithm 1) and implemented as baseline BL6 (`crates/experiments/src/bl6.rs`). |

## What this changes in the claim

The claim must be worded as: *to the best of our knowledge, no prior work models routing-protocol
behaviour under attack inside an enterprise network (OSPF state computed in the model, a router
taken over by earlier exploit steps, lies about its own links or prefixes that change other routers'
forwarding) in a host attack graph, and maintains the attack costs exactly under such changes with
proven incremental bounds.* Internet-scale infrastructure attacker planning that includes routing
(Speicher et al. 2018; Di Tizio et al. 2023) and the MANET hijack facts of Acosta et al. must be
cited as the closest work. Still to do by a person: the ACM DL full-text search, and the two closed
full texts above.
