# kgcs-spec

The **KGCS standard**: the single source of truth for semantics and contracts. Every other repo in the [Ariadna-KGCS organization](https://github.com/Ariadna-KGCS) pins a released version of this repo.

**KGCS** (Knowledge Graph for CyberSecurity) is a deterministic grounding layer that lets AI systems reason about cybersecurity without hallucination. Agents answer by following an explicit causal chain through the knowledge graph — `CPE → CVE/CVSS → CWE → CAPEC → ATT&CK → {D3FEND, CAR, SHIELD, ENGAGE}` — never by guessing.

## The causal chain

```mermaid
flowchart LR
    CPE --> CVE["CVE / CVSS"]
    CVE --> CWE
    CWE --> CAPEC
    CAPEC --> ATTACK["ATT&CK"]
    ATTACK --> D3FEND
    ATTACK --> CAR
    ATTACK --> SHIELD
    ATTACK --> ENGAGE

    classDef frozen fill:#1F4E79,color:#fff,stroke:#2E6CB5;
    class CPE,CVE,CWE,CAPEC,ATTACK frozen;
```

Every standard module, SHACL shape and contract in this repo exists to make this chain
traversable and enforceable — no shortcut edges, no merged identifiers, full provenance
per hop.

## Layout

- `ontology/core/` — core OWL ontology (v1.0, **frozen**)
- `ontology/standards/` — per-standard OWL modules: CPE, CVE, CVSS, CWE, CAPEC, ATT&CK, D3FEND, CAR, SHIELD, ENGAGE (v1.0, **frozen**), plus versioned modules scoped to one standard (`cwe-enrichment`, `cwe-consequences`, `capec-consequences`, `cve-applicability`, `cve-weakness-provenance`, `cve-enrichment`)
- `ontology/standards/atlas-ontology-v1.1.owl` — MITRE ATLAS as a parallel matrix beside ATT&CK (v1.2.1, ADR-0004; ATLAS-native edges `ACHIEVES` / `SPECIALIZES`); `atlas-ontology-v1.0.owl` (v1.2.0) is sealed and deprecated
- `ontology/extensions/` — versioned cross-cutting modules: asset extension (v1.0, frozen), ATT&CK–core alignment, graph labels, build metadata (v1.1, with load counters), decision extension (KEV, EPSS, SSVC; v1.2, ADR-0003), derivation provenance of the bridge edges into ATT&CK (v1.3, ADR-0009, Proposed)
- `shapes/` — SHACL shapes per standard + rule-engine spec
- `mappings/` — standard→OWL mapping docs + coverage matrix
- `contracts/` — machine-readable contracts (JSON Schema): graph schema for agents, request/response envelopes, per-agent responses (systems, offensive, defensive, full chain, ATLAS)
- `docs/` — namespace policy, model documentation, glossary, ADRs
- `tests/` — validation harness (`python -m pytest`): parse, meta-SHACL, OWL↔SHACL alignment, JSON Schema, ABox fixtures with negative cases

## Rules

- Frozen v1.0 artifacts are never modified; successors are new versioned files.
- Module location: a versioned module scoped to one standard lives in `ontology/standards/<std>-<module>-vX.Y.owl` and declares its terms in that standard's namespace; a cross-cutting module lives in `ontology/extensions/`. Frozen files are never moved.
- The causal chain `CPE → CVE/CVSS → CWE → CAPEC → ATT&CK → {D3FEND, CAR, SHIELD, ENGAGE}` is part of the standard: no shortcut edges.
- Decision inputs (CISA KEV, FIRST EPSS, CISA SSVC) are leaf nodes adhered to `Vulnerability` by one edge each (`HAS_KEV_ENTRY`, `HAS_EPSS`, `HAS_SSVC`); they never touch the chain and KGCS never computes with them (ADR-0003).
- MITRE ATLAS is a parallel matrix beside ATT&CK (`AtlasTactic`, `AtlasTechnique`, `AtlasSubTechnique`, `AtlasMitigation`), outside the chain; its only cross-standard edge is `ADAPTED_FROM` to an ATT&CK technique, written only where ATLAS declares `attack-reference` (ADR-0004).
- Every change ships as a tagged release with a CHANGELOG entry; consumers (`kgcs-pipeline`, `kgcs-server`) upgrade by moving their pin.

## Status

**v1.3.0** (tag `v1.3.0`) — `Vulnerability.vulnStatus` and `description` (`cve-enrichment-v1.0.owl`, both required), provenance on the five bridge edges into ATT&CK (ADR-0009, Proposed), load counters (`build-metadata-v1.1.owl`), CWE 5.0 vocabulary values, and additive contracts for the query agents: full-chain and ATLAS responses, id lists and paging, an answer trace and an ATLAS annex to chain answers (ADR-0004 amendment, Proposed). ADR-0005 (two graphs) ships with it, still Proposed. A graph built with spec 1.2 validates against its own pin, not against 1.3.

**v1.2.1** (2026-09-27; tag `v1.2.1`) — ATLAS-native edge names: `ACHIEVES` / `SPECIALIZES` replace the label-scoped `PART_OF` / `SUBTECHNIQUE_OF` (ADR-0004 open question 1); `atlas-ontology-v1.1.owl` supersedes the sealed v1.0, `shapes/atlas.shacl.ttl` v1.1. **v1.2.0** (2026-09-27; tag `v1.2.0`) — decision extension: `KevEntry`, `EpssScore`, `SsvcDecision` adhered to `Vulnerability` (ADR-0003, Accepted), `shapes/decision.shacl.ttl`; ATLAS module: `atlas-ontology-v1.0.owl`, `shapes/atlas.shacl.ttl` (ADR-0004, Accepted); `build.shacl.ttl` v1.2, namespace policy v1.2. **v1.1.0** (2026-09-26) — first minor release on top of the frozen v1.0 baseline. It adds versioned modules (CWE enrichment, consequences, CVE applicability, CAUSED_BY provenance, graph labels, ATT&CK–core alignment, build metadata), the validation harness, and the 2026-09-26 graph-quality fixes. See `CHANGELOG.md`. **v1.0.0**: the frozen KGCS v1.0 baseline, migrated verbatim from the seed repo (OWL byte-identical).

### Open decisions (2026-12-26)

- **Proposed ADRs** — accept or amend [ADR-0009](docs/adr/ADR-0009-bridge-edge-provenance.md) (provenance of the bridge edges), the [ADR-0004](docs/adr/ADR-0004-atlas-module.md) amendment (ATLAS beside chain answers) and [ADR-0005](docs/adr/ADR-0005-local-graph.md) (two graphs).
- **OWL 2 DL** — with imports resolving, ROBOT `validate-profile` reports 37 violations from nine defects, all in sealed files (`ariadna-org/docs/owl-dl-profile-2026-12-21.md`, measured before the v1.3 modules, which have not been checked); v1.3.0 does not fix them. Either successor modules in a later release (which needs a choice, OWL or SHACL, for the four malformed cardinality rules in `engage` and `shield`), or the defects documented as known issues in the ontology paper and fixed later.
- **Controls → ATT&CK** (from [`docs/analysis/watch-list-sources-2026-12-21.md`](docs/analysis/watch-list-sources-2026-12-21.md)) — an ADR for a new defensive layer from `Technique` (CTID Mappings Explorer: CIS 8.1.2 and ISO 27001:2022 at ATT&CK 19.1 first; ATT&CK mitigations `M####` before or not), or keep controls as an outbound seam in kgcs-integrations.
- **CTID KEV → ATT&CK** (same analysis) — a CVE→Technique mapping, i.e. a shortcut: it can only be admitted to KGCS-source under ADR-0008 (D2 rule 7); whether to admit it there as the first curated source, or to keep it as a research comparison only.
- **OSV.dev** (from [`docs/analysis/pipeline-references-2026-12-21.md`](docs/analysis/pipeline-references-2026-12-21.md)) — an ADR admitting it as a source (PURL applicability from `Vulnerability` beside the CPE configurations, per-ecosystem licensing, dated snapshot), or leave it to the organisation side (osv-scanner in kgcs-integrations).

## Validation

```bash
pip install -r requirements-dev.txt
python -m pytest
```

The harness fails on any file that parses to zero triples, on any shape reference that no OWL module declares, and on any fixture individual that does not conform. The inference mode is fixed (`tests/conftest.py`, `INFERENCE_MODE`).

## License

[Apache 2.0](LICENSE). CPE, CVE, CVSS, CWE, CAPEC, ATT&CK, D3FEND, CAR, SHIELD and ENGAGE remain the property of their respective owners (NIST, MITRE); this repo only models their semantics and preserves source-specific provenance.
