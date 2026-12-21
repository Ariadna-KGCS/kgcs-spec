# Watch-list sources: CTID Mappings Explorer, OWASP OpenCRE, OWASP AIVSS — 2026-12-21

**Authors:** Humbert Costas, Laia Cabot · **Layer:** MotherHacker (R+I+D)
**Question:** can these sources be compared with KGCS, or bring new standards into it?
**The same document is kept in kgcs-spec and kgcs-integrations**; each repository lists the decisions that concern it. The kgcs-research copy is in Catalan.

## Method

- Clones and static reading (README, data format, parsers, metadata): `center-for-threat-informed-defense/attack-control-framework-mappings` (`0422b1a`, 2024-04-03, inactive) and its successor `center-for-threat-informed-defense/mappings-explorer` (`c533ebe`, 2026-12-17); `OWASP/OpenCRE` (`2402133`, 2026-11-24); `OWASP/www-project-artificial-intelligence-vulnerability-scoring-system` (`a8abf77`, 2026-12-21). None was executed.
- The graph through the `kgcs-neo4j` connector: database `kgcs-2026-11-27` (spec 1.2.1, pipeline `683f42b`, ATT&CK downloaded 2026-11-27 with `modified-max` 2026-11-04, KEV `2026.11.25`).
- OpenCRE and AIVSS were not measured: OpenCRE serves its data from opencre.org, and AIVSS is a scoring method with no dataset.

## Summary

1. **Mappings Explorer (CTID) is the most valuable of the three, and it holds two different things.**
   - **Controls → ATT&CK** (NIST 800-53, CIS, ISO 27001, CSA CCM, CRI Profile; also AWS, Azure, GCP, M365): would hang from ATT&CK as a new defensive branch, like D3FEND — **not a shortcut**. It is the clearest candidate for a new standard; KGCS does not load ATT&CK mitigations either (no `Mitigation` label).
   - **KEV → ATT&CK** (CVE → technique, typed `exploitation_technique`, `primary_impact`, `secondary_impact`): **a CVE→Technique edge, the shortcut KGCS forbids.** It is the curated CVE→ATT&CK mapping the ontology paper already names as the repair for the CAPEC→ATT&CK bridge; under kgcs-spec ADR-0008 (D2 rule 7) it can only enter KGCS-source as an admitted source, and any use inside the chain needs its own ADR.
2. **The comparison can be run today, and the result is strong.** For the 419 KEV CVEs CTID maps (enterprise, ATT&CK 16.1), all are in the graph with a `KevEntry`; the KGCS chain (`CAUSED_BY` → `DEMONSTRATED_BY` → `IMPLEMENTS`) reaches a technique for **125** (29.8 %), shares at least one technique with CTID for **13** (3.1 %), and shares the exploitation technique for **4 of 405**. Log4Shell: CTID gives `T1190` (exploitation) and `T1486`, `T1496`, `T1505`, `T1608` (impact); the KGCS chain, through CWE-20/400/502/917, reaches seven other techniques. The two sources answer different questions — CTID how this CVE was exploited, KGCS which attack patterns the weakness class admits.
3. **ATT&CK version matters.** Each mapping is pinned to one ATT&CK version (KEV only at 16.1; NIST 800-53 rev5 at 16.1 at most). **15 of the 470** technique ids of the NIST 16.1 mapping are missing from the graph (the whole `T1562` family and `T1070.001`/`.002`, now under `T1685`); all 404 ids of the CIS 19.1 mapping are present. Any load must use a version aligned with the build's ATT&CK or go through the revoked-id remap table.
4. **OpenCRE (CC0) is a comparison, not a load.** It is a hub: Common Requirement (CRE) ↔ sections of standards. Its CAPEC→CRE links are **automatic** (from the related CWE, type `AutomaticallyLinkedTo`, `capec_parser.py`), it suggests links by embedding similarity (`prompt_client.py`), and its data has no versioned snapshots (`make upstream-sync` pulls from opencre.org). The hand-curated CWE ↔ requirement links (ASVS, NIST 800-53, ISO 27001, OWASP Top 10, NIST AI 100-2, ATLAS) are the useful part: a seam towards controls in kgcs-integrations, or a KGCS-source source if a dated snapshot is fixed.
5. **AIVSS has nothing to load today.** v1.0 is announced for **2026-12-22**. It is a **CVSS v4.0 extension** (FIRST extensions framework): five metrics (LC, CP, AP, RH, ES) beside an unchanged CVSS vector; no public set of scored CVEs; **no ATLAS ids** in its files (its taxonomy is OWASP Agentic Top 10 ASI01–ASI10). The website repository has no license (`LICENSE.md` is a TODO); the calculator is Apache-2.0. Its own extension file marks FIRST validation as not submitted and the decision overlay as experimental and uncalibrated. If CNAs ever publish AIVSS vectors in CVE records, it would be one more versioned score beside CVSS, with an ADR like ADR-0003 — not attached to ATLAS.

## Mappings Explorer (CTID)

License: Apache-2.0. The older `attack-control-framework-mappings` (NIST 800-53 to ATT&CK 8.2–12.1, STIX and XLSX) is frozen since 2024 and points to Mappings Explorer.

Latest version per framework (enterprise unless stated):

| Framework | ATT&CK | Framework version | Mappings | Capabilities | Techniques | Mapping types |
|---|---|---|---|---|---|---|
| NIST 800-53 | 16.1 | rev5 | 5,410 | 109 | 566 | `mitigates` |
| CIS Controls | 19.1 | 8.1.2 | 1,225 | 152 | 404 | `mitigates`, `non_mappable` |
| ISO 27001 | 19.1 | 2022 | 879 | 93 | 313 | `mitigates`, `non_mappable` |
| CSA CCM | 17.1 | 4.1 | 940 | 204 | 213 | `mitigates`, `non_mappable` |
| CRI Profile | 16.1 | v2.1 | 2,152 | 60 | 430 | `mitigates` |
| VERIS | 19.1 | 1.4.1 | 1,270 | 193 | 589 | `related_to` |
| **KEV** | 16.1 | 07/28/2025 | 1,183 (+45 mobile) | **419 CVEs** (+14 mobile) | 155 | `exploitation_technique`, `primary_impact`, `secondary_impact` |
| AWS / Azure / GCP / M365 | 19.1 / 16.1 / 19.1 / 16.1 | 2025–2026 | 531 / 972 / 540 / 806 | 30 / 38 / 58 / 38 | 228 / 412 / 294 / 218 | `technique_scores` (protect / detect / respond scores) |
| Intel vPro | 15.1 | 08/20/2024 | 261 | 6 | 158 | per product (Windows 11, CrowdStrike) |

Fit with KGCS:

- **Normative controls (NIST, CIS, ISO, CSA, CRI):** a new defensive layer from `Technique`/`SubTechnique`, beside D3FEND, CAR, SHIELD and ENGAGE; the edge is the one the source declares (`mitigates`), with the file's provenance (framework, framework version, ATT&CK version). It does not shorten the chain. **It needs an ADR** (a new standard, like ADR-0003 and ADR-0004) and a choice: controls as their own nodes, or ATT&CK mitigations (`M####`) loaded first.
- **Vendor products (AWS, Azure, GCP, M365, Intel):** vendor scores over techniques. Under the rules they would be stored verbatim, with date and version, never as confidence. They fit kgcs-integrations (local data of an organisation using that cloud) better than public KGCS.
- **VERIS:** incident action ↔ technique (`related_to`). Outside the chain; research material.
- **KEV → ATT&CK:** the CVE→Technique shortcut. Under ADR-0008 it enters KGCS-source as an admitted source; it never enters KGCS without an ADR defining a chain profile that uses it. Coverage: 419 of the 1,805 `KevEntry` nodes of the build (23 %).

Measured comparison (`kgcs-2026-11-27`, 419 CVEs, parent-technique level, strict chain without CAPEC `CHILD_OF`):

| | CVEs |
|---|---|
| In the graph, with `HAS_KEV_ENTRY` | 419 |
| With no CWE | 27 |
| KGCS chain reaches a technique | 125 |
| At least one technique shared with CTID | 13 |
| Exploitation technique shared (out of 405 with `exploitation_technique`) | 4 |

CTID gives a median of 2 techniques per CVE; the KGCS chain, when it reaches ATT&CK, a median of 3 (maximum 25: CWE-200 leads to 59 CAPEC patterns). CTID's most frequent exploitation techniques: T1190 (154), T1204 (44), T1068 (40), T1078 (35). One agreement as an example: CVE-2023-44487 (HTTP/2 Rapid Reset) reaches `T1499` (Endpoint Denial of Service) through CWE-400, which CTID also gives as primary impact. Three of the 155 ids of the KEV mapping are missing from the graph (`T1562`, `T1562.001`, `T1070.001`); "Impair Defenses" is now `T1685` and "Clear Windows Event Logs" `T1685.005`.

This does not mean the chain "fails": the CWE/CAPEC chain reasons about classes, CTID's mapping about cases. Both can be served together and kept apart, which is the thesis of KGCS-source and of the paper.

## OpenCRE

- A catalogue of Common Requirements (CRE) linked to sections of dozens of standards (ASVS, NIST 800-53 v5, ISO 27001, OWASP Top 10, LLM Top 10 and AI Exchange, NIST AI 100-2, SSDF, PCI DSS, CCM, SAMM, CWE, CAPEC, MITRE ATLAS — one spreadsheet parser each); web application, REST API and its own MCP server (`application/mcp`); Neo4j for gap analysis between standards. License CC0 1.0.
- Link types: `Linked To`, `Is Part Of`, `Contains`, `Related`, `Automatically linked to`, `Remediated by`/`Remediates`, `TestedBy`/`Tests`.
- CAPEC: each pattern is linked to the CREs of its related CWEs with `AutomaticallyLinkedTo` — a derived edge no source declares.
- The `prompt_client` suggests CRE links by embedding similarity (pgvector, fixed threshold).
- Data is not versioned in the repository; `make upstream-sync` pulls the current upstream, built from a master spreadsheet.

Fit: not as KGCS edges (a hub — CWE ↔ CRE ↔ control links standards through a node no source owns, and part of the links are automatic); yes as a comparison for the paper ("standards graph by common requirement" against the causal chain); and the curated CWE ↔ requirement part as a seam ("which controls or requirements cover this weakness" without going through ATT&CK), in kgcs-integrations (outbound) or in KGCS-source with a dated snapshot (ADR-0008 rule 7).

## AIVSS

- v1.0, publication date 2026-12-22 per the repository; replaces the arithmetic v0.5/v0.8 with categorical metrics and lookup tables.
- `aivss-extension.json` declares the vector `AIVSS:1.0` with five metrics beside an unchanged CVSS v4.0 assessment; `first_validation_status: not-submitted`, `effect_class_status: unvalidated`, `decision_overlay_status: experimental-uncalibrated`.
- The repository holds the calculator, input and report schemas and the ASI01–ASI10 sheets; no list of scored vulnerabilities; no ATLAS reference.

Fit: none today. If AIVSS vectors are ever published in CVE records (for instance as a CVSS extension in a CNA or ADP container), they would be one more score from `Vulnerability`, beside CVSS 2/3.x/4.0, never combined, with an ADR like ADR-0003. Until then, a reference for the AI part of the paper.

## Open decisions

1. **Controls → ATT&CK as a new standard:** (a) an ADR in kgcs-spec for a controls layer from `Technique`, starting with CIS 8.1.2 and ISO 27001:2022 (ATT&CK 19.1, aligned with the build), deciding first whether ATT&CK mitigations are loaded before it — cost: ADR, OWL module, SHACL, mapping, loader, build; or (b) keep it in kgcs-integrations as an outbound seam, not in the graph — cheaper, but the graph keeps not knowing that controls exist.
2. **CTID KEV → ATT&CK:** (a) pre-register the comparison experiment in kgcs-research now, with these figures as the starting point, and take it to the paper; or (b) wait for KGCS-source (ADR-0008) and admit it there as the first curated source. Not exclusive; (a) needs no spec change.
3. **OpenCRE and AIVSS:** no action now; reference and contrast. OpenCRE only if the seam towards requirements is ever wanted.

## Not verified

- OpenCRE data was not downloaded; how many CWE/CAPEC links are curated versus automatic is not known.
- The AIVSS specification PDF was not read; the statements come from the repository and `aivss-extension.json`.
- The KEV comparison is at parent-technique level on the strict chain; with CAPEC `CHILD_OF` or sub-techniques the figures would change; no revoked-id remap was applied.
- The build's ATT&CK is a raw download with no version number; equivalence to 19.x is inferred from the CIS 19.1 fit.
- Whether Mappings Explorer data carries a license other than the code's (Apache-2.0) was not checked.
