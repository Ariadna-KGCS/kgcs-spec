# ADR-0004 — ATLAS module: a parallel matrix beside ATT&CK, bridged only by ADAPTED_FROM

**Status:** Accepted (2026-09-27, HC); amended 2026-09-27 for spec v1.2.1 (open question 1: ATLAS-native edge names). The amendment of 2026-12-26 (ATLAS beside chain answers, spec v1.3.0, last section) is Proposed, pending acceptance by HC
**Scope:** modelling of MITRE ATLAS (Adversarial Threat Landscape for AI Systems) tactics, techniques, sub-techniques and mitigations in the KGCS graph, and of the one relation ATLAS declares towards ATT&CK
**Deciders:** Humbert Costas
**Spec artifacts:** `ontology/standards/atlas-ontology-v1.1.owl` (v1.2.1; supersedes the sealed, deprecated `atlas-ontology-v1.0.owl` of v1.2.0), `shapes/atlas.shacl.ttl` v1.1, `shapes/build.shacl.ttl` v1.2 (`ATLAS` key), `mappings/atlas-to-owl-v1.0.md`, `mappings/mapping-coverage-matrix-v1.2.md`, `docs/namespace-policy-v1.2.md`, `contracts/agent-consumable-schema.md` (invariant 10), `contracts/agent-consumable-schema.json` (`definitions.AtlasTacticProperties`, `AtlasTechniqueProperties`, `AtlasMitigationProperties`, `AdaptedFromEdgeProperties`)

## Context

ATT&CK describes adversary behaviour against enterprise, mobile and ICS
systems. MITRE ATLAS describes adversary behaviour against **AI-enabled
systems** (model access, poisoning, evasion, prompt injection, agent tool
abuse) with the same shape: tactics, techniques, sub-techniques,
mitigations and case studies. KGCS decision D-Q8 (`kgcs-research`,
2026-09-27) brings ATLAS into spec v1.2.0 as a parallel matrix, without
extending the causal chain.

**Source, verified on 2026-09-27** (`mitre-atlas/atlas-data`, full profile in
`mappings/atlas-to-owl-v1.0.md`):

- `dist/ATLAS-latest.yaml` is a symlink to `dist/v6/ATLAS-latest.yaml`,
  itself a symlink to `dist/v6/ATLAS-2026.09.yaml`. Format `6.0.0`, content
  release `2026.09` (`collection.version`), released 2026-09-15
  (`dist/manifest.yaml`); byte-identical to the `v2026.09` GitHub release
  asset. The session plan named content `2026.05`; four monthly releases
  have shipped since.
- `stix-atlas.json` is **not** in `atlas-data/dist/`. It is a release asset
  of `v2026.09` (STIX 2.1, generated from the same YAML by
  `tools/atlas_to_stix.py`). The copy in `mitre-atlas/atlas-navigator-data`
  is stale (collection `0.1`, 170 techniques, no ATT&CK references) and
  must not be used.
- Format 6.0.0 keys objects by id: `tactics` 16 (`AML.TA####`),
  `techniques` 208 (120 `AML.T####`, 88 `AML.T####.###`), `mitigations` 40
  (`AML.M####`), `case-studies` 73 (`AML.CS####`), and a separate
  `relationships` map (1,355 entries) typed `achieves` (technique →
  tactic, 225), `specializes` (sub-technique → technique, 88; always the
  id prefix), `mitigates` (mitigation → technique, 361), `employs` (case
  study → technique, 665) and `sequences` (matrix → tactic with
  `position`, 16).
- **The field that declares adaptation from ATT&CK is `attack-reference`**
  (`{id, url}`), an optional attribute of the ATLAS object itself: on 44
  techniques (31 top-level, 13 sub-techniques; 39 distinct ATT&CK targets),
  on 14 tactics and on 4 mitigations. In STIX it is the
  `external_references[]` entry with `source_name = "mitre-attack"`
  (62 = 44 + 14 + 4). There is no relationship object for it and no
  other field (`description` prose aside) that links ATLAS to ATT&CK.

Rules of this repo that constrain the design:

1. **Hard Rule 2.** The chain `CPE → CVE/CVSS → CWE → CAPEC → ATT&CK →
   {D3FEND, CAR, SHIELD, ENGAGE}` is the standard; no shortcut edges.
   ATLAS techniques look like ATT&CK techniques, so the temptations are
   `CAPEC → ATLAS` (IMPLEMENTS), `ATLAS → D3FEND` (MITIGATED_BY) and
   treating an ATLAS technique *as* a `Technique`.
2. **Hard Rule 5.** Source-specific identifiers never mix across
   taxonomies: `AML.T0050` is not `T1059`, even when ATLAS says one was
   adapted from the other.
3. **Hard Rule 1.** `attck-ontology-v1.0.owl` is frozen; ATLAS cannot be
   added to it.

## Decision

### D1 — Parallel matrix in its own namespace, four labels

A new standard-scoped module `ontology/standards/atlas-ontology-v1.0.owl` (v1.1 since spec v1.2.1)
in a new namespace `atlas:` (`http://www.motherhacker.me/kgcs/ontology/atlas#`,
registered in `docs/namespace-policy-v1.2.md`):

| OWL class | Graph label | Source | Key |
| --- | --- | --- | --- |
| `atlas:AtlasTactic` | `AtlasTactic` | `tactics` | `atlasId` `AML.TA####` |
| `atlas:AtlasTechnique` | `AtlasTechnique` | `techniques` without a `specializes` edge | `atlasId` `AML.T####` |
| `atlas:AtlasSubTechnique` | `AtlasSubTechnique` | `techniques` with a `specializes` edge | `atlasId` `AML.T####.###` |
| `atlas:AtlasMitigation` | `AtlasMitigation` | `mitigations` | `atlasId` `AML.M####` |

The four classes are pairwise disjoint and disjoint with the ATT&CK and
Core classes they resemble (`kgcs:Technique`, `kgcs:Tactic`,
`attack:SubTechnique`, `kgcs:AttackPattern`, `kgcs:DefensiveTechnique`).
Labels carry the `Atlas` prefix so no Cypher `MATCH (t:Technique)` ever
returns an ATLAS node. `AtlasSubTechnique` is **not** declared a subclass of
`AtlasTechnique`: the graph keeps separate labels, and the ATT&CK module's
`SubTechnique ⊑ Technique` axiom is exactly the OWL-vs-graph contradiction
recorded in `attck-core-alignment-v1.0.owl`; this module does not repeat it.
Datatype properties are camelCase and equal to the graph property names,
as in the ATT&CK module (`atlasId`, `name`, `description`, `maturity`,
`platforms`, `createdDate`, `modifiedDate`, `matrixPosition`, `categories`,
`lifecyclePhases`).

### D2 — Edges inside ATLAS: ACHIEVES, SPECIALIZES, MITIGATES (ATLAS-only types)

*Amended for spec v1.2.1 (2026-09-27, open question 1).* As accepted in
v1.2.0 this section reused the ATT&CK relationship types, scoped by label.
HC's answer to open question 1 adopts alternative A5 instead: ATLAS uses its
own relationship names.

```
(:AtlasTechnique|AtlasSubTechnique)-[:ACHIEVES]->(:AtlasTactic)         source: achieves
(:AtlasSubTechnique)-[:SPECIALIZES]->(:AtlasTechnique)                  source: specializes
(:AtlasMitigation)-[:MITIGATES]->(:AtlasTechnique|AtlasSubTechnique)    source: mitigates
```

OWL (`atlas-ontology-v1.1.owl`): `atlas:achieves`, `atlas:specializes`
(functional), `atlas:mitigates` — properties in `atlas:`, **not** aligned to
`attack:contains_by`, `kgcs:belongs_to`, `attack:subtechnique_of` or
`kgcs:mitigated_by`. The graph relationship types `ACHIEVES` and
`SPECIALIZES` are the source's own names and are used by no other standard,
so an ATLAS node never carries an ATT&CK `PART_OF` or `SUBTECHNIQUE_OF` and
no ATT&CK count or export can include an ATLAS edge. The v1.0 properties
`atlas:part_of` / `atlas:subtechnique_of` (sealed in
`atlas-ontology-v1.0.owl`) are deprecated and fail the closed shapes.
`MITIGATES` keeps the source's direction
(mitigation → technique), unlike the chain's `MITIGATED_BY` (technique →
D3FEND), because it is a different relation from a different publisher.

- `ACHIEVES` is written for **every** `achieves` entry, including the 94 on
  sub-techniques. This differs from the ATT&CK graph, where
  `SubTechnique` nodes carry no `PART_OF`; the ATLAS source states the
  sub-technique's tactic explicitly, and in 2026.09 every sub-technique's
  tactics are a subset of its parent's (0 exceptions; a Warning shape
  guards it). Open question 2.
- `sequences` (matrix → tactic, `position`) becomes the datatype property
  `matrixPosition` on `AtlasTactic` (1–16). There is no matrix node: ATLAS
  has one matrix.
- `mitigates[].description` (present on all 361) is not mapped in v1.0
  (Exclusions).

### D3 — Not a hop of the chain: no CAPEC → ATLAS, no ATLAS → defences

ATLAS is beside ATT&CK, not after CAPEC and not before D3FEND:

- **Closed shapes.** The four node shapes are `sh:closed`: an ATLAS node may
  carry only its own datatype properties and the ATLAS edges above, plus
  `ADAPTED_FROM`. `AtlasTechnique → DefensiveTechnique` (`kgcs:mitigated_by`),
  `→ DetectionAnalytic`, `→ DeceptionTechnique`, `→ Weakness` … are
  Violations (`atlas-technique-to-d3fend.ttl`).
- **Boundary guard.** `atlas:AtlasBoundaryShape` (SHACL-SPARQL on
  `?s ?p $this`) rejects any edge **into** an ATLAS node whose subject is
  not an ATLAS node or whose predicate is not an ATLAS edge.
  `AttackPattern -[IMPLEMENTS]-> AtlasTechnique` (`capec-implements-atlas.ttl`)
  and `Technique -[SUBTECHNIQUE_OF]-> AtlasTechnique` are Violations.
- No ATLAS term is aligned to a Core term; no alignment module is added.
  Agent templates never mix `Technique` and `AtlasTechnique` in one path
  except through `ADAPTED_FROM` (contract invariant 10).

### D4 — ADAPTED_FROM: the only cross-standard edge, with the source field as provenance

```
(:AtlasTechnique|AtlasSubTechnique)-[:ADAPTED_FROM {sourceField, attackReferenceId, attackReferenceUrl}]->(:Technique|SubTechnique)
```

- Written **only** where the ATLAS object carries `attack-reference`; never
  inferred from names, descriptions or tactic overlap. One edge per ATLAS
  technique (the field is single-valued); a target may receive several
  (`T1596` ← 3, `T1595` ← 3, `T1211` ← 2).
- Target resolution: the ATT&CK `attackId` equal to `attack-reference.id`,
  `Technique` for `T####`, `SubTechnique` for `T####.###`. Levels need not
  match (31 technique → technique, 8 sub → sub, 5 sub → technique). The
  shared bridge rule of `attck-to-owl-v1.0.md` (v1.1) applies unchanged:
  revoked targets are remapped along `revoked-by`, deprecated targets are
  dropped, and unresolved ids are dropped and counted.
- Provenance on the edge: `sourceField` (always `"attack-reference"`),
  `attackReferenceId` and `attackReferenceUrl` (both verbatim from the
  source). In RDF the edge is reified as one `atlas:AdaptedFromStatement`
  per `atlas:adapted_from` triple, the ADR-0002 `CAUSED_BY` pattern.
  Missing provenance is a Violation (there are no legacy ADAPTED_FROM
  edges); a target whose `attackId` differs from `attackReferenceId` is a
  Warning (legitimate only after a revoked-by remap).
- `atlas:adapted_from` has no inverse: ATT&CK nodes gain no outgoing edge,
  and the ATT&CK shapes are unchanged.
- Resolution on `kgcs-v11` (2026-09-27): 38 of 39 distinct targets exist
  (30 `Technique`, 8 `SubTechnique`, all `enterprise`); `T1656`
  (Impersonation, cited by `AML.T0073`) is absent from the loaded ATT&CK
  bundles. Expected on a `kgcs-v11`-equivalent chain: **43 edges** from 44
  source rows, 1 unresolved.

### D5 — Scope of module v1.0

In: the four classes, the four edges, the properties in D1.
Out (listed in the Exclusions table of the coverage matrix):

- **Case studies** (`AML.CS####`, 73: 50 `Exercise`, 23 `Incident`; 665
  `employs` edges with `tactic`, `step-id`, `leads-to` procedure steps).
  They are incidents and red-team exercises: the ATLAS analogue of ATT&CK
  Groups/Campaigns, which KGCS does not load either. **Candidate** for an
  `AtlasCaseStudy` module (v1.1 of this module, own ADR): label
  `AtlasCaseStudy`, edge `EMPLOYS` with the step metadata as edge
  properties, `type`, `date` + `date-granularity`, `actor`, `target`,
  `reporter`.
- `attack-reference` on **tactics** (14) and **mitigations** (4): not
  mapped. A tactic bridge is possible (all 14 targets are enterprise
  tactics) but the card scopes `ADAPTED_FROM` to techniques; KGCS has no
  ATT&CK mitigation class, so the mitigation references have no target.
  Open question 3.
- `references[]` (bibliography), `uuid`, per-relationship `description`.

### D6 — Build metadata

`shapes/build.shacl.ttl` v1.2 adds `ATLAS` to the `sourceSnapshots`
vocabulary: `ATLAS=<collection.version>` (e.g. `ATLAS=2026.09`). The
loader reads the versioned file `dist/v6/ATLAS-<release>.yaml` (or the
release asset), not the `ATLAS-latest.yaml` symlink, so the value is
reproducible.

### Validation (`shapes/atlas.shacl.ttl`)

Six node shapes: `atlas:AtlasTacticShape`, `atlas:AtlasTechniqueShape`,
`atlas:AtlasSubTechniqueShape`, `atlas:AtlasMitigationShape` (closed; id
patterns, vocabularies, cardinalities; sub-technique id prefix = parent id
and tactic subset by SPARQL), `atlas:AdaptedFromStatementShape`
(provenance fields, target class, one statement per edge, edge exists) and
`atlas:AtlasBoundaryShape` (incoming-edge guard over the four classes).
Negative fixtures, at least one per shape, pinned in
`tests/fixtures/negative/manifest.json`.

## Alternatives considered

**A1 — ATLAS techniques as ATT&CK `Technique` nodes with `domains = ["atlas"]`.**
Reuses every ATT&CK template and shape. Rejected: breaks Rule 5 (`AML.*`
ids under `attackId`), pulls ATLAS into the chain (a CAPEC `IMPLEMENTS` or
D3FEND `MITIGATED_BY` edge to an ATLAS technique would become valid), and
`attck.shacl.ttl` closes `domains` to enterprise | mobile | ics.

**A2 — Extend the chain: `AttackPattern → AtlasTechnique` or `AtlasTechnique → D3FEND`.**
Rejected: no source declares either edge (CAPEC has no ATLAS mappings;
D3FEND has none), so each would be KGCS inference; and Hard Rule 2.

**A3 — `ADAPTED_FROM` as `owl:equivalentClass` / `skos:exactMatch` between
individuals.** Rejected: ATLAS says *adapted from*, not *identical to*; the
AI-specific scope differs; and an equivalence would let reasoners merge
ids across taxonomies (Rule 5).

**A4 — No ATT&CK link at all.** Simplest. Rejected: the source declares
44 adaptations; dropping a published cross-reference loses the only way an
agent can go from an AI-system technique to the enterprise defences
reachable from ATT&CK (read-only, through `ADAPTED_FROM`, never as a
chain hop).

**A5 — Separate edge names (`ACHIEVES`, `SPECIALIZES`) instead of reusing
`PART_OF` / `SUBTECHNIQUE_OF`.** Avoids any count collision with ATT&CK.
Not chosen in v1.2.0 (the session card fixed the reused names; the collision
risk was to be handled by label scoping). **Adopted in v1.2.1** by HC's
answer to open question 1 (2026-09-27); D2 now describes it.

**A6 — STIX (`stix-atlas.json`) as the source of record.** Same counts, but
drops `maturity` and ATLAS's own relationship types. The YAML is chosen;
the STIX equivalents are listed in the mapping doc for cross-checking.

## Consequences

- **Spec:** new module, shape file, mapping doc; `build.shacl.ttl` v1.2
  gains `ATLAS`; namespace policy v1.2 gains `atlas:`; contract labels
  `AtlasTactic`, `AtlasTechnique`, `AtlasSubTechnique`, `AtlasMitigation`,
  edges `ACHIEVES` / `SPECIALIZES` (ATLAS-only, v1.2.1), `MITIGATES`,
  `ADAPTED_FROM`; invariant 10. No frozen file is modified; ATT&CK shapes
  and Core are untouched.
- **Counts in the graph (v1.2.1).** Loading ATLAS adds 225 `ACHIEVES` and
  88 `SPECIALIZES` edges and leaves every `PART_OF` and `SUBTECHNIQUE_OF`
  count unchanged, qualified or not. As accepted in v1.2.0 (reused names)
  these two types would have grown by 225 / 88 and every consumer count
  would have had to qualify both endpoint labels; the v1.2.1 rename removes
  that obligation (see the edge-names note below).
- **Pipeline (session Q18, not done here):** downloader `mitre_atlas`
  (versioned YAML, pinned release); `load_atlas.py` after `load_attck.py`
  (ADAPTED_FROM needs the ATT&CK nodes); unique constraint on `atlasId`
  per label; expected counts 16 / 120 / 88 / 40 nodes, 225 `ACHIEVES`, 88
  `SPECIALIZES`, 361 `MITIGATES`, `ADAPTED_FROM` = 44 − unresolved (43
  against the `kgcs-v11` ATT&CK load); post-load checks in
  `mappings/atlas-to-owl-v1.0.md`. **Chain loaders must show an empty diff.**
- **Agents (`kgcs-server`):** ATLAS is a separate entry point (an AI-system
  technique), not a continuation of a CVE path. A template may go
  `AtlasTechnique -[:ADAPTED_FROM]-> Technique` and then use the ATT&CK
  defensive edges, and must say so in `provenance` (the hop is ATLAS's
  `attack-reference`, not KGCS inference).
- **Edge names (v1.2.1, open question 1).** The research snapshot script
  and `validation/extract_neo4j_stats.py` (`kgcs-research`) count and export
  `PART_OF` / `SUBTECHNIQUE_OF` without label qualification. With the
  v1.2.0 names every ATLAS load would have entered those ATT&CK counts and
  exports and broken the `kgcs-v11` / `kgcs-v12` chain-equivalence gate
  unless each consumer was patched. With `ACHIEVES` / `SPECIALIZES` no
  ATLAS edge can enter an ATT&CK count or export, and those consumers need
  no change for ATLAS. Cost: `atlas-ontology-v1.0.owl` was already sealed
  by tag `v1.2.0` (Hard Rule 1), so the rename ships as a successor module
  `atlas-ontology-v1.1.owl`; v1.0 stays in the repo, deprecated in the
  coverage matrix, with its two edge properties marked `owl:deprecated` in
  v1.1. No graph carries ATLAS edges yet (the loader is session Q18), so no
  data migration is needed.
- **Research:** the T1656 gap (ATT&CK technique cited by ATLAS but absent
  from the `kgcs-v11` ATT&CK load) is a data-quality finding for the ATT&CK
  loader, outside this ADR.

## Open questions — resolved on acceptance (2026-09-27)

HC accepted this ADR as written on 2026-09-27 (commit `1ace23a`). For
questions 2–6 no separate answer was recorded, so each resolves to the option
the *Decision* section implements (the one marked *proposed* when the question
was raised), recorded by the session on 2026-09-27 from that acceptance.
Question 1 has HC's own answer of 2026-09-27, which the release-notes commit
`60bb876` recorded wrongly as the proposed option; it is corrected below and
applied in spec v1.2.1. Reversing
any item is a CHANGELOG note on a v1.2.x, not a silent edit of this list.

1. **Edge names.** Reuse `PART_OF` / `SUBTECHNIQUE_OF` scoped by label
   (proposed, as the card specifies) or introduce `ACHIEVES` /
   `SPECIALIZES` (A5) so no ATT&CK count can ever include ATLAS edges?

   **Resolved (HC, 2026-09-27):** Adopt A5. `ACHIEVES`
   (`AtlasTechnique|AtlasSubTechnique → AtlasTactic`, OWL `atlas:achieves`)
   and `SPECIALIZES` (`AtlasSubTechnique → AtlasTechnique`, OWL
   `atlas:specializes`). Reason: the research snapshot script and
   `validation/extract_neo4j_stats.py` count and export `PART_OF` /
   `SUBTECHNIQUE_OF` without label qualification; ATLAS edges must never
   enter an ATT&CK count or export. `MITIGATES` and `ADAPTED_FROM` are
   unchanged. Applied in spec v1.2.1 (`atlas-ontology-v1.1.owl`,
   `shapes/atlas.shacl.ttl` v1.1); see D2 and *Consequences*.

2. **`PART_OF` (since v1.2.1 `ACHIEVES`) on sub-techniques.** Write all 225 `achieves` entries
   (proposed; the source states them) or only the 131 on top-level
   techniques, mirroring the ATT&CK graph?

   **Resolved:** All 225 `achieves` entries, sub-techniques included: the source states them.

3. **Tactic `attack-reference`.** Add `ADAPTED_FROM` from `AtlasTactic` to
   enterprise `Tactic` (14 edges, all targets exist on `kgcs-v11`), or keep
   the bridge technique-only (proposed for v1.0)?

   **Resolved:** Bridge technique-only in v1.0. `AtlasTactic → Tactic` (14 edges) stays a v1.2.x candidate.

4. **Case studies.** Confirm out of v1.0 and whether an `AtlasCaseStudy`
   module (D5) is wanted for v1.3.

   **Resolved:** Case studies out of v1.0. An `AtlasCaseStudy` module (D5) is a candidate for the phase-C release (v1.3), decided there.

5. **`maturity` and `platforms`.** Stored verbatim with closed vocabularies
   (`Feasible | Demonstrated | Realized`; `Enterprise | Predictive AI |
   Generative AI | Agentic AI`): a new value in a future release fails
   validation until the shape is updated. Confirm the strictness
   (Violation), or downgrade to Warning.

   **Resolved:** Closed vocabularies for `maturity` and `platforms` at Violation: a new source value fails validation until the shape is updated, which is the intended signal.

6. **T1656.** Record the missing ATT&CK technique as a finding for the
   ATT&CK loader / bundle refresh (proposed), or block Q18 on it?

   **Resolved:** `T1656` recorded as a finding for the ATT&CK loader / bundle refresh (session Q18 report); Q18 is not blocked on it.

## Amendment (2026-12-26, HC): ATLAS beside chain answers

**Status of this amendment:** Proposed (drafted 2026-12-26), pending acceptance
by Humbert Costas. The decision accepted on 2026-09-27 stays Accepted.
For spec v1.3.0, `contracts/agent-consumable-schema.md` already carries the
amended invariant 10.

### Why

Decision of Humbert Costas (2026-12-26): an answer along the chain may show,
next to each ATT&CK technique it reaches, the ATLAS techniques that ATLAS
declares as adapted from it. Invariant 10 as accepted did not allow this: no
template could reach an `Atlas*` node from a Vulnerability, Weakness or
AttackPattern.

### What changes

- **Contract invariant 10** gets one exception. An answer may annex, to each
  ATT&CK technique a path has already reached, the ATLAS techniques that
  declare `ADAPTED_FROM` it or one of its sub-techniques. The annex is read
  backwards along that edge, is never counted as a hop or in the confidence,
  names ATLAS `attack-reference` in `provenance`, and never states that the
  vulnerability enables the ATLAS technique.
- **D3** and the *Agents* point of *Consequences* are read with that
  exception. ATLAS is still not a continuation of a CVE path: the annex sits
  beside the path.
- **Response contracts:** the annex is the optional `atlas_adaptations` list of
  `offensive-response.json` and `defensive-response.json` (in a full-chain
  response, inside those parts).

### What does not change

- **No edge.** No new relationship type. `ADAPTED_FROM` keeps its direction
  and has no inverse: ATT&CK nodes gain no outgoing edge. The annex is only a
  direction of reading.
- **No shape.** No ontology or SHACL change for this amendment; the closed
  shapes and the boundary guard of D3 stay as they are, with no CAPEC → ATLAS
  and no ATLAS → defences.
- **No hop.** The causal chain (Hard Rule 2) is unchanged, and alternative A2
  stays rejected.
