KGCS SHACL Shapes
==================

This folder contains SHACL shape files that validate the KGCS OWL ontology (schema-level TBox consistency) and enforce core causal-chain invariants. Each file uses real KGCS namespace prefixes — no placeholder namespaces.

## Shape Files

| File | Validates |
|---|---|
| `core.shacl.ttl` | Causal-chain invariants (SH-CORE-01 through SH-CORE-07): AFFECTS target, no shortcut edges, relationship directions |
| `cpe.shacl.ttl` | Platform (cpeUri CPE 2.3 pattern, cpeNameId UUID), PlatformConfiguration (matchCriteriaId UUID, criteria CPE 2.3 pattern) |
| `cve.shacl.ttl` (v1.3) | Vulnerability (cveId pattern, published, source; v1.3 `vulnStatus` in the NVD status vocabulary and `description`, exactly one of each), Reference (referenceUrl); NVD applicability layer: VulnerabilityConfiguration / VulnerabilityConfigurationNode keys, exactly one HAS_NODE parent, MATCHES_PLATFORM targets resolve to canonical Platforms, every AFFECTS backed by a non-negated vulnerable leaf (SHACL-SPARQL) — one to one with the pipeline post-load checks; v1.2 CAUSED_BY provenance (ADR-0002): reified `cve:CausedByStatement` with aligned `sources`/`sourceRoles`/`types` lists of equal length, closed vocabularies, one statement per (CVE, CWE) pair; CAUSED_BY without provenance is a Warning |
| `cvss.shacl.ttl` | Score (scoreId, version enum, baseScore range 0.0–10.0) |
| `cwe.shacl.ttl` (v1.3) | Weakness (cweId pattern, abstraction enum; v1.1 enrichment properties with XSD-required fields `minCount 1` and enum facets, 14 mapping reasons), Consequence sub-nodes (v1.2, ADR-0001, CWE 27-value impact vocabulary); the reason and impact values added in spec 1.3 come from the CWE 5.0 catalog |
| `capec.shacl.ttl` (v1.1) | AttackPattern (capecId pattern, name), Consequence sub-nodes (ADR-0001, CAPEC 10-value impact vocabulary) |
| `attck.shacl.ttl` (v1.1) | Technique (attackId T####, PART_OF minCount), SubTechnique (T####.###, SUBTECHNIQUE_OF cardinality), Tactic (TA####, phaseName); v1.1 `domains` required on all three (`attack:domain`, graph vocabulary `enterprise`/`mobile`/`ics`), PART_OF domain coherence (`attack:PartOfDomainCoherenceShape`) and SUBTECHNIQUE_OF domain coherence (`attack:SubtechniqueOfDomainCoherenceShape`), both SHACL-SPARQL |
| `d3fend.shacl.ttl` | DefensiveTechnique (d3fendId `D3-*` pattern as Warning — loader fallback exists, name) |
| `car.shacl.ttl` | DetectionAnalytic (analyticId pattern CAR-####-##-###, title) |
| `shield.shacl.ttl` | DeceptionTechnique (techniqueId DTE####, name) |
| `engage.shacl.ttl` | EngagementConcept (at least one of: activityId EAC/SAC, approachId EAP/SAP, goalId EGO/SGO — all patterned) |
| `build.shacl.ttl` (v1.3) | BuildMetadata (specVersion semver, buildTimestamp, pipelineCommit hex, sourceSnapshots `<SOURCE>=<snapshot>`; v1.1 at most one value per SOURCE; v1.2 SOURCE vocabulary gains `KEV` and `EPSS`; v1.3 optional loadCounters `<STEP>.<counter>=<n>`, one value per key) |
| `decision.shacl.ttl` (v1.0) | Decision extension (ADR-0003): `KevEntry`, `EpssScore`, `SsvcDecision` — closed node shapes (no edge may leave a decision node), field validation with the CISA / FIRST / SSVC vocabularies, one node per CVE (KEV) / per (CVE, scoreDate) (EPSS) / per (CVE, timestamp) (SSVC) and cveId agreement with the adhering Vulnerability (SHACL-SPARQL); `*AdherenceShape`s reject any incoming edge other than the has_* edge from a Vulnerability; `decision:VulnerabilityDecisionEdgesShape` checks edge targets and `HAS_KEV_ENTRY` maxCount 1 |
| `atlas.shacl.ttl` (v1.1, spec v1.2.1) | ATLAS module (ADR-0004, `atlas-ontology-v1.1.owl`): `AtlasTactic` (AML.TA####, matrixPosition), `AtlasTechnique` (AML.T####, at least one ACHIEVES), `AtlasSubTechnique` (AML.T####.###, exactly one SPECIALIZES parent whose id is the prefix), `AtlasMitigation` (AML.M####) — closed node shapes with the ATLAS vocabularies (maturity, platforms, categories, lifecycle phases); `atlas:AtlasSubTechniqueTacticSubsetShape` (Warning); `atlas:AdaptedFromStatementShape`, `atlas:AdaptedFromProvenanceShape` (every ADAPTED_FROM carries its `attack-reference` provenance) and `atlas:AdaptedFromReferenceAgreementShape` (Warning, revoked-by remap); `atlas:AtlasBoundaryShape` rejects any edge into an ATLAS node from outside ATLAS |
| `build.shacl.ttl` (v1.2, ATLAS) | SOURCE vocabulary also gains `ATLAS` (`ATLAS=<collection.version>`) |
| `derivation.shacl.ttl` (v1.0, spec v1.3) | Provenance of the edges `IMPLEMENTS`, `MITIGATED_BY`, `DETECTED_BY`, `COUNTERED_BY`, `DISRUPTS` (ADR-0009, Proposed): `derivation:BridgeStatementShape` — reified edge with index-aligned `ruleIds` / `citedIds` / `declaredBy` lists, closed rule and source vocabularies, one statement per existing edge; no coverage shape (post-load check) |

## Key Invariants (core.shacl.ttl)

- `SH-CORE-01`: `AFFECTS` must target `PlatformConfiguration`, never `Platform` directly.
- `SH-CORE-02`: No direct `Vulnerability → Technique` shortcut (must go through CWE → CAPEC).
- `SH-CORE-03`: `CAUSED_BY` must target `Weakness`.
- `SH-CORE-04`: `exploited_by` (graph: `DEMONSTRATED_BY`) source must be `Weakness`.
- `SH-CORE-05`: `IMPLEMENTS` source must be `AttackPattern`.
- `SH-CORE-06`: Every `Technique` has at least one `PART_OF` edge to a `Tactic`.
- `SH-CORE-07`: Every `SubTechnique` has exactly one `SUBTECHNIQUE_OF` parent.

SH-CORE-06 only counts edges. That `PART_OF` stays inside the Technique's
ATT&CK domain is checked by `attack:PartOfDomainCoherenceShape` in
`attck.shacl.ttl` v1.1 (`sh:Violation`). **Graphs loaded with kgcs-pipeline
pinned to spec 1.0.0 fail this shape by design (618 edges on kgcs-demo). The
kgcs-pipeline loader change in session Q5 fixes this.** With the graph
vocabulary for `domains`, this is the only v1.1 ATT&CK shape kgcs-demo
fails (verified by Cypher on 2026-09-26: 0 nodes with a missing or
out-of-vocabulary `domains`, 0 of 540 `SUBTECHNIQUE_OF` edges cross-domain).

## Decision leaves and `sh:closed` (v1.2)

`decision.shacl.ttl` is the first shape file to use `sh:closed`. The harness
closure (`INFERENCE_MODE = "alignment-owlrl"`) asserts a reflexive
`owl:sameAs` on every node, so the closed shapes list `rdf:type` and
`owl:sameAs` in `sh:ignoredProperties`; a consumer validating an RDF export
without that closure needs no change. The incoming-edge guards
(`kev:KevEntryAdherenceShape` etc.) are SHACL-SPARQL over `?s ?p $this`,
excluding `owl:sameAs` for the same reason. Together they make Hard Rule 2
checkable for the decision layer: a `KevEntry → Weakness` edge fails
`sh:closed`, a `Weakness → SsvcDecision` edge fails the adherence guard (and
SH-CORE-04), and a `Vulnerability -[HAS_EPSS]-> KevEntry` edge fails both
`sh:class` and the guard. KEV `cwes` are strings on the entry and never
edges (ADR-0003).

`atlas.shacl.ttl` (v1.2, ADR-0004) applies the same two mechanisms to a
parallel matrix rather than to leaves: the four ATLAS node shapes are
closed (an `AtlasTechnique → DefensiveTechnique` edge fails `sh:closed`),
and `atlas:AtlasBoundaryShape` rejects any edge into an ATLAS node that is
not an ATLAS-internal edge from an ATLAS node (a CAPEC `IMPLEMENTS` or an
ATT&CK `SUBTECHNIQUE_OF` onto an ATLAS technique fails it). The one edge
that leaves ATLAS, `ADAPTED_FROM`, is allowed by the closed shapes and must
carry its provenance statement. Since v1.1 (spec v1.2.1) the ATLAS
hierarchy edges are `ACHIEVES` (`atlas:achieves`) and `SPECIALIZES`
(`atlas:specializes`), relationship types ATLAS does not share with ATT&CK,
so the ATT&CK and Core shapes never see them and no ATT&CK `PART_OF` /
`SUBTECHNIQUE_OF` count includes them. A node still carrying the v1.0
`atlas:part_of` / `atlas:subtechnique_of` fails the closed shapes.

## SHACL-SPARQL severity

SHACL reads `sh:severity` from the **shape**, not from an
`sh:SPARQLConstraint` node. pySHACL ignores a severity set on the constraint
and reports `sh:Violation`. The v1.1 SPARQL shapes therefore set severity on
the node shape (`cve:CausedByProvenanceCoverageShape` is a Warning because
of this). The pre-existing `cve:AffectsBackedByApplicabilityShape` sets
`sh:Violation` on its constraint, which has no effect but is harmless
because Violation is the default.

## v1.1 Candidates — D3FEND semantic constraints

`d3fend.shacl.ttl` v1.0 validates identity only (`d3fendId`, `name`). Design intent from an exploratory draft (archived in `kgcs-research/notes/d3fend-shacl-shapes-v1.0-draft.md`) proposes semantic constraints for a future `d3fend.shacl.ttl` v1.1:

- `countersTechnique`: every DefensiveTechnique must counter >= 1 ATT&CK Technique.
- `producesEffect`: mandatory, from a controlled DefensiveEffect vocabulary (Detect, Prevent, Delay, Degrade, Disrupt, Contain, Restore, Reveal).
- `actsOnArtifact`: mandatory reference to a concrete DigitalArtifact.
- Forbidden direct links: DefensiveTechnique -> Vulnerability/Weakness/AttackPattern (complements SH-CORE shortcut rules on the defensive side).

Any v1.1 implementation must use canonical KGCS namespaces and valid SHACL (the draft used placeholder prefixes and non-standard `sh:path ?p` patterns). New versioned file; v1.0 stays frozen.

## Alignment modules and inference mode (v1.1)

Two cross-cutting modules in `ontology/extensions/` make the shapes resolvable without touching any frozen file:

- `graph-labels-v1.0.owl` declares the seven label properties the loaders set and the shapes constrain but no v1.0 module declared (`attack:name`, `attack:phaseName`, `car:title`, `cve:referenceUrl`, `d3fend:name`, `engage:name`, `shield:name`). Every `sh:path` now resolves to a declared OWL term (`tests/test_shapes.py::test_every_shape_reference_resolves_to_declared_owl_term`).
- `attck-core-alignment-v1.0.owl` asserts `attack:Technique ≡ kgcs:Technique`, `attack:Tactic ≡ kgcs:Tactic`, `attack:contains_by ≡ kgcs:belongs_to` (same direction in both frozen files) and `attack:subtechnique_of ⊑ kgcs:subtechnique_of`. Without it, `attck.shacl.ttl` and SH-CORE-06/07 (`sh:class attack:*`) contradict SH-CORE-05 (`sh:class kgcs:Technique`) on any single-typed node.

The alignment only takes effect under materialisation. The harness fixes the mode: OWL-RL closure over *data + alignment modules only*, then pySHACL with `inference="none"` (`tests/conftest.py`, `INFERENCE_MODE = "alignment-owlrl"`). Full RDFS/OWL-RL over the frozen TBox is not usable: `attack:attackId` carries eleven `rdfs:domain` classes, so every subject of `attackId` would be inferred a Technique, a Tactic, a Group … and every `TechniqueShape` constraint would fire on Tactics. Consumers validating exported graph data must reproduce this mode.

## Known v1.0 deviations (recorded, not fixed — successors only)

- `cwe:technical_impact` / `cwe:mapping_reasons`: the comments in the frozen `cwe-consequences-v1.0.owl` and `cwe-enrichment-v1.0.owl` list 25 impacts and 12 reasons; `cwe.shacl.ttl` admits 27 and 14 (CWE 5.0 catalog). The shape is normative.
- `capec:capecId`: OWL v1.0 range `xsd:integer`; KGCS IDs are patterned strings (`CVE-`, `CWE-`, `T####`, `D3-`, `CAR-`, `DTE####`, `CAPEC-`), the ETL builds `"CAPEC-<n>"` and `capec.shacl.ttl` enforces `^CAPEC-\d+$`. Allow-listed in `tests/test_shapes.py` (`DATATYPE_DEVIATIONS`); fix = `capec-ontology-v1.1.owl` successor.
- `capec:consequenceLikelihood`: frozen OWL comment lists "Always, Often, Sometimes, Rare, Unknown"; the CAPEC XSD and the shapes use High, Medium, Low, Unknown (ADR-0001). Same successor.
- `attack:SubTechnique`: the frozen ATT&CK module declares `attack:SubTechnique ⊑ attack:Technique`; the graph keeps `SubTechnique` as a separate label with no `PART_OF` and no `IMPLEMENTS`, and `attck.shacl.ttl` follows the graph (`^T\d{4}$` on Technique, `^T\d{4}\.\d{3}$` on SubTechnique). Under full OWL semantics the alignment equivalence would make sub-techniques `kgcs:Technique` and the Technique identity pattern would fail on them; the alignment module therefore asserts nothing about `attack:SubTechnique` and the harness closure excludes the frozen hierarchy. OWL v1.1 candidate: drop or re-scope the subclass axiom in an ATT&CK successor.
- SHIELD: `shield:DefensiveTechnique ⊑ kgcs:DefensiveTechnique` (frozen) while the graph label, `contracts/agent-consumable-schema.md` and `shield.shacl.ttl` use `kgcs:DeceptionTechnique` (`COUNTERED_BY`). Decided 2026-09-06: document only; fix in a SHIELD successor.
- D3FEND: the frozen module declares `d3fend:references_cwe` / `d3fend:cwe_addressed_by` and `d3fend:counters_attack_pattern` / `capec_referenced_by` (DefensiveTechnique ↔ Weakness / AttackPattern). No loader writes them, and the archived D3FEND draft would forbid exactly these links. Whether they are the "third-party curated edge with explicit provenance" exception or forbidden shortcuts is an open policy call; the D3FEND v1.1 shapes (above) depend on it.
- `attack:domain` / graph `domains`: STIX `x_mitre_domains` values are `enterprise-attack`, `mobile-attack`, `ics-attack` (frozen OWL comment). The graph layer stores the short form `enterprise`, `mobile`, `ics`, which `load_attck.py` derives from the bundle file name. `attck.shacl.ttl` v1.1 validates the graph form. An RDF export keeps the short form; mapping table in `mappings/attck-to-owl-v1.0.md`.
- `cve:published` / `cve:lastModified`: OWL range and `sh:datatype` are `xsd:dateTime`, but the graph layer stores the NVD ISO-8601 strings verbatim (`load_cve.py`), so Cypher must compare strings, never `datetime(...)` (kgcs-demo fresh-load report 2026-09-06, finding 5). An RDF export must type the literals as `xsd:dateTime` for the shapes to hold.
- Engage and SHIELD modules embed example individuals inside the TBox (`engage:EGO0001`, `engage:EAP0001`, `engage:EAC0001`, `shield:DTE0001`, `shield:DTA0001`, `shield:DOS0027`, `shield:DUC0040`, `shield:DPR0001`). `engage:EAC0001` lacks `engage:name` and yields one pre-existing `sh:Warning` when the OWL files are validated as data (`tests/test_shapes.py::test_tbox_as_data_has_no_violations` tolerates exactly that one Warning).

## Future design intent (from archived drafts)

Two exploratory drafts (archived in `kgcs-research/notes/shacl-constraints-draft.md` and `shacl-profiles-draft.md`) contain design intent worth considering when the corresponding extensions exist. Not implementable today — they target extensions (Incident, Risk, ThreatActor) that are not part of the frozen v1.0 baseline:

- **Extension guardrails**: evidence-backed incidents, claim-based attribution (never direct Incident -> ThreatActor), risk scores that cannot override CVSS.
- **Trust-tier SHACL profiles (SOC / Exec / AI)**: same graph, different validation contracts per consumer — SOC requires evidence and high confidence; Exec allows aggregated attribution with mandatory rationale; AI forbids cross-extension jumps and unanchored risk.

Caution: the constraints draft reuses IDs SH-CORE-01..03 with *different* semantics than the normative `core.shacl.ttl` shapes above. Any future adoption must assign fresh IDs (e.g. SH-INC-*, SH-RISK-*, SH-TA-*, SH-TRUST-*) and use canonical KGCS namespaces.

## Naming layers (OWL vs graph)

KGCS uses two naming layers: OWL properties are snake_case (`kgcs:exploited_by`, `attack:contains_by`, `attack:subtechnique_of`) while Neo4j relationships are SCREAMING_CASE (`DEMONSTRATED_BY`, `PART_OF`, `SUBTECHNIQUE_OF`). SHACL `sh:path` values must use the OWL names; shape messages may reference the graph names. Graph-layer node properties (`name`, `title`, `referenceUrl`, `phaseName`) are declared by `ontology/extensions/graph-labels-v1.0.owl` since v1.1. Edge properties have no plain-triple form. `cve-applicability-v1.0.owl` maps the boolean `MATCHES_CRITERIA.vulnerable` to sub-properties. `cve-weakness-provenance-v1.0.owl` reifies each `CAUSED_BY` edge as a `cve:CausedByStatement` (`rdf:Statement`) whose list-valued edge properties are `rdf:List`s; shapes reach list members with `prop / rdf:rest* / rdf:first`. The harness accepts `rdf:` terms in shape paths without an OWL declaration (`tests/test_shapes.py`, `BUILTIN_NAMESPACES`).

## Running Validation

In this repo (spec self-validation, no graph needed):

```bash
pip install -r requirements-dev.txt
python -m pytest            # parse, meta-SHACL, alignment, contracts, ABox fixture + negatives, doc links
```

Validating the OWL files alone as data is vacuous — the TBox holds (almost) no instances, so `sh:targetClass` shapes never bind. The harness therefore validates `tests/fixtures/kgcs-abox.ttl` (one individual per node shape; `test_every_node_shape_has_a_focus_node_in_fixture` fails if any shape has none) and every mutation in `tests/fixtures/negative/` against the results listed in `manifest.json`. A new shape is not done until it has a focus node and a negative case.

In `kgcs-pipeline` (pinned spec copy + live graph):

```bash
python validation/validate_all_standards.py                 # shapes vs spec/ontology (TBox)
python validation/validate_all_standards.py --standard attck
python validation/validate_all_standards.py --post-load     # Cypher integrity checks (requires Neo4j)
```
