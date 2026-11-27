# ADR-0005 — Two graphs: KGCS and the local graph, joined at query time by KGCS keys

**Status:** Proposed (drafted 2026-11-06 for HC review; amended 2026-11-18: D1 rewritten as logical separation with two deployment profiles, D3 key names and build stamp corrected, the curated-edge references of D4 and D6 pointed at a planned ADR; acceptance pending that ADR and HC review of this wording)
**Scope:** where organisation-specific security state lives (assets, configurations, scanner and EDR findings, alerts, deployed controls, own detection rules, commercially sourced threat intelligence, agent-written annotations), how it references KGCS, and what may never be written into KGCS at runtime
**Deciders:** Humbert Costas
**Spec artifacts (this ADR):** none in `ontology/` or `shapes/`. This is a placement-and-join policy. It implies: a new section in `docs/EXTENDING.md` ("Local graph"), a new invariant in `contracts/agent-consumable-schema.md` (templates may read a local graph; responses name the graph of every hop), and one line in `README.md`. Vocabularies for local observations (findings, alerts, controls) are **not** defined here; they come as their own versioned modules under their own ADRs.
**Origin:** idea recorded on 2026-09-30 ("cartografia del laberint"); made concrete by the EDR/XDR integration analysis of 2026-11-06, where an EDR is the first real source of a local graph.

## Context

KGCS v1.2.1 is a graph of *published standards*: CPE, CVE/CVSS, CWE, CAPEC,
ATT&CK, D3FEND, CAR, SHIELD, ENGAGE, plus the decision leaves (KEV, EPSS,
SSVC; ADR-0003) and ATLAS (ADR-0004). Every build is reproducible from
public sources (`BuildMetadata.sourceSnapshots`), validated by SHACL, and
identical for every user. Nothing in it belongs to one organisation.

The asset extension v1.0 (`docs/asset-extension-ontology-v1.0.md`, frozen)
already draws the line for one kind of organisation-specific data:
`Asset` and `AssetConfiguration` are "contextual, organisation-specific,
not part of Core"; exposure is inherited only through
`AssetConfiguration → maps_to → PlatformConfiguration`; derived edges are
"recomputable, not authoritative, not stored in Core" and, when
materialised, "tagged as derived". Its §11 anticipates two more layers it
deliberately leaves out: a *risk extension* (probabilistic scoring) and an
*incident extension* (temporal observations).

What the spec does **not** say is where those instances physically live,
how they reference KGCS nodes, and what provenance they must carry. The
question became concrete on 2026-11-06 while analysing an integration with
an EDR/XDR platform. Such a platform
produces, per organisation: a software inventory (vendor/product/version
strings, no CPE), vulnerability findings per host (CVE plus the vendor's
own exploitability rating), detections mapped to ATT&CK technique IDs,
and threat-actor intelligence under a commercial licence. Every one of
these is valuable to join with the causal chain, and every one of these
would corrupt KGCS if written into it: the graph would stop being
reproducible from public sources, a dump could leak customer data, and a
vendor's proprietary score would sit next to public, dated decision inputs
as if it were one of them.

The alternative paths were weighed in session (see *Alternatives*). The
decision below takes option B as the default deployment profile and, since
the amendment of 2026-11-18, admits option A as a second profile under
conditions (see *Evidence for the amendment of 2026-11-18*).

## Decision

### D1 — Two graphs: logical separation mandatory, physical separation a deployment profile

There are two graphs, KGCS and the local graph:

| | **KGCS** | **Local graph** |
|---|---|---|
| Content | Published standards and decision inputs only | Organisation-specific security state |
| Identity | A build (`BuildMetadata`, `sourceSnapshots`, `spec_version`) | An organisation (or tenant) and an ingestion history |
| Writers | `kgcs-pipeline` loaders, at build time | Integration adapters and agents, at run time |
| Validation | SHACL shapes of the spec | Shapes of the local modules (future ADRs) |
| Shareable | Yes, as a dump or a public instance | Never outside the organisation |

They are always **logically** separate:

1. Every local node carries the local marker label defined by the
   local-observation module, and local labels and relationship types are
   disjoint from KGCS labels and relationship types.
2. A local edge points from a local node to a KGCS node, at the hop D4
   allows. No edge is ever stored with a KGCS node as its subject.
3. A local node refers to KGCS by key under a local property name,
   together with `kgcsBuild` (D3). It never uses a KGCS property name, and
   it never copies a KGCS node.
4. The public KGCS build is validated (spec SHACL, post-load checks) as
   built or restored, before any local data is attached. A build that
   contains a node with the local marker is not a KGCS build.
5. No dump, export or public instance contains a local node.

**Physical** separation is a deployment profile:

- **Separate databases** (default). KGCS and the local graph are different
  Neo4j databases, reached with `USE`, two round trips or a composite
  database. They may run on the same instance (as `kgcs-demo`, `kgcs-v12`
  and `kgcs-2026-11` do today). A refresh restores or builds a new KGCS
  database and reconciles local references by key; the local database is
  not touched.
- **Single database.** An organisation restores or builds a public KGCS
  build and ingests its local data into the same database through pipeline
  extensions. It is allowed only when all of the following hold: the
  combined database is never dumped for distribution or shared; every
  refresh exports the local state that cannot be replayed from its source,
  restores the new public build, re-imports, re-attaches by key and
  recomputes derived edges; references to ATLAS nodes stay keys, not
  relationships; and the local layer is validated by the local module's
  shapes. This profile is for an organisation's own instance: the public
  KGCS build and every published dump are never produced from it.

In both profiles D2–D6 hold, and the public KGCS build is never modified.

### D2 — Nothing writes to KGCS at run time

Agents, adapters, SOAR workflows and users write only to the local graph.
KGCS changes only by a new build of `kgcs-pipeline` against a tagged spec.
This restates and strengthens the existing "agents are read-only" rule of
`kgcs-server`: read-only on KGCS, write on the local graph.
In the single-database profile "KGCS" means every node with a KGCS label
and every relationship with a KGCS type: no run-time statement creates,
changes or deletes one.

### D3 — References, not copies: the local graph points to KGCS by key

A local node that refers to a KGCS node carries the KGCS key as a string
property with the KGCS pattern. The value is the key the KGCS build
enforces as unique for the target label:

| KGCS label | KGCS key property | Local property |
|---|---|---|
| `Platform` | `cpeUri` | `kgcsCpeUri` |
| `PlatformConfiguration` | `matchCriteriaId` | `kgcsMatchCriteriaId` |
| `Vulnerability` | `cveId` | `kgcsCveId` |
| `Weakness` | `cweId` | `kgcsCweId` |
| `AttackPattern` | `capecId` | `kgcsCapecId` |
| `Technique`, `SubTechnique`, `Tactic` | `attackId` | `kgcsAttackId` |
| `DefensiveTechnique` | `d3fendId` | `kgcsD3fendId` |
| `DetectionAnalytic` | `analyticId` | `kgcsAnalyticId` |
| `DeceptionTechnique` | `techniqueId` | `kgcsTechniqueId` |
| `EngagementConcept` | `activityId`, `approachId`, `goalId` | `kgcsActivityId`, `kgcsApproachId`, `kgcsGoalId` |
| `AtlasTactic`, `AtlasTechnique`, `AtlasSubTechnique`, `AtlasMitigation` | `atlasId` | `kgcsAtlasId` |

The table lists the keys; which labels a local fact may reference is
decided by D4. The local property never has the KGCS property name: a KGCS
shape may select its focus nodes by property (`d3fend:DefensiveTechniqueShape`
does), so a local node carrying `d3fendId` would be validated as a KGCS
node in the single-database profile. The local name is `kgcs` plus the
KGCS key property (naming open, question 8).

A local node never carries a copy of the KGCS node, and no KGCS node is
replicated into the local graph. The join is performed at query time by
key. In the single-database profile the reference may also be materialised
as a relationship from the local node to the KGCS node (D1 rule 2; never
into an ATLAS node); the key property stays mandatory, because it is what
re-attaches the local layer after a refresh.

Each reference records `kgcsBuild`, the build it was last resolved
against, so that dangling references can be detected after a KGCS rebuild
(a withdrawn CVE, a revoked technique). The build stamp is
`<pipelineCommit>@<buildTimestamp>` of the `BuildMetadata` node: v1.2.1
builds carry no `buildId` property. An explicit `BuildMetadata.buildId`
with that value is proposed for the build-metadata successor module.

### D4 — The seam is at the hop the source asserts

A local node enters the causal chain only at the hop its source actually
speaks about, and only at a chain node (or an ATLAS node):

| Local fact | Source asserts | Enters KGCS at | Never |
|---|---|---|---|
| Software inventory item | vendor / product / version | `PlatformConfiguration` via `AssetConfiguration → maps_to` (CPE resolved by a deterministic resolver outside the graph) | `Vulnerability` directly |
| Vulnerability finding on an asset | a CVE on a host | `Vulnerability` | `Technique` |
| Detection / alert | an ATT&CK technique (and tactic) | `Technique` | `Vulnerability`, `Weakness` |
| Deployed control / own rule | a defensive technique or a technique it covers | `DefensiveTechnique` / `Technique` | — |
| Commercial actor intelligence | techniques used, CVEs exploited | `Technique`, `Vulnerability` — each edge with its licence and source | any KGCS write (D6) |

Hard Rule 2 holds across the seam: no local shortcut may join two hops of
the chain (`Alert → Vulnerability`, `Actor → Weakness`). A question that
needs a hop the chain cannot provide (for example a technique with no
incoming CAPEC) is answered "no deterministic path", never by inference.

Derived local edges (`Asset → directly_exploitable_by → Technique`,
asset extension §8) remain permitted in the local graph only, tagged
`derived: true`, with `derivedFrom` (the hop list) and `kgcsBuild`, and
are recomputed on every KGCS rebuild.

In the single-database profile a reference to an ATLAS node is a key
property only, never a relationship (D1); the ATLAS boundary shape of
v1.2.1 stays unchanged.

### D5 — Provenance per assertion; proprietary values verbatim

Every local node and edge carries `source` (system identifier),
`sourceRef` (the record or API object it came from), `sourceVersion`
(API or feed version), `observedAt` and `ingestedAt`. Vendor-computed
values (an EDR exploitability rating, a scanner severity, an intel
confidence) are stored verbatim on the local node with their date and
version, exactly as ADR-0003 stores EPSS: nothing in KGCS computes,
combines, ranks by or interprets them, and no KGCS template consumes them
as a confidence input. Agent responses that use a local fact cite both
provenances: the KGCS build for the chain hops and the local `source` for
the local hops.

### D6 — Licence travels with the data

A local edge sourced from a licensed feed carries `licence` and
`redistributable: false`. Such edges are never promoted to KGCS, never
exported, and never shown in a public demo. Whether KGCS admits curated
third-party edges at all, and under which source and provenance criteria,
is not decided here: it is the subject of a separate ADR on edge classes
(planned as ADR-0008, not yet written). This ADR fixes only that a
licensed, non-redistributable source cannot qualify.

## Alternatives considered

- **A — One database, labelled.** Local nodes in the same Neo4j database as
  KGCS, distinguished by labels and a `source` property. Simpler to operate
  and to query, and the only layout that fits the one-database limit of
  Neo4j Community. Rejected on 2026-11-06 as the layout: it breaks
  reproducibility of a build, every fresh load (`fresh-load.md`, 4 gated
  steps) has to preserve or re-ingest local data, a dump could carry
  customer data, and SHACL validation of the chain has to exclude labels
  by convention. Admitted on 2026-11-18 as the single-database profile of
  D1, for an organisation's own instance derived from a public build: the
  public build stays reproducible because it is never the combined
  database; the other three costs remain and are stated as conditions.
- **B — Two databases, join at query time** (default profile). Rebuilds of
  KGCS never touch local data; a local graph can be deleted, versioned or
  isolated per organisation; no dump risk. Cost: cross-graph queries need
  `USE` or two round-trips, the server must resolve keys, and more than
  one standard database needs Neo4j Enterprise.
- **C — Snapshot a KGCS subset into the local graph.** Copy the chain nodes
  the organisation references. Rejected: replication drifts, every KGCS
  rebuild invalidates the copy, and the copy is a partial KGCS that will be
  mistaken for the whole.
- **D — RDF federation (SPARQL `SERVICE`).** KGCS and local as triple
  stores. Rejected for now: the runtime graph is Neo4j (`kgcs-server`,
  explorer, MCP); nothing downstream speaks SPARQL.

## Evidence for the amendment of 2026-11-18

Read-only analysis against spec v1.2.1 and `kgcs-pipeline` `devel`
(`1d486fd`); pySHACL 0.40.2 on throwaway fixtures. Nothing was executed
against a database.

- **Shapes.** Of the 50 named node shapes, one fails on a local edge into a
  D4 seam target: `atlas:AtlasBoundaryShape`, for an edge into an
  `AtlasTechnique`. The seven closed shapes (four ATLAS, three decision
  leaves) fail only if an edge is stored with the KGCS node as subject.
  `d3fend:DefensiveTechniqueShape` selects its focus nodes by the
  `d3fendId` property, hence the local property names of D3.
- **Post-load checks.** Of the 35 Cypher checks of `kgcs-pipeline` plus its
  two structural ones, one fails on a local edge into a seam target
  (`atlas_boundary`); eight more fail only if the local layer reuses a KGCS
  label or relationship type.
- **Not enforced in either profile.** A local node that joins two hops of
  the chain, or that reuses a KGCS predicate, passes every shape: no local
  shape exists yet.
- **Local state.** Of 16 kinds of local fact, six have no source to replay
  them from (agent annotations, analyst case state, hand-entered asset
  criticality, ingestion timestamps, the dated history of vendor values,
  the history of reference resolution). In the single-database profile
  they survive a refresh only through export and re-import.
- **Edition.** Neo4j 2026.10: Community allows exactly one standard
  database, Enterprise any number; composite databases are Enterprise
  only. The published KGCS dump is in Block format, which Community cannot
  load.
- **Not measured.** The duration of a refresh in either profile.

## Consequences

Positive:
- KGCS stays reproducible, public and identical for everyone; the "no
  shortcut" rule applies at the seam, not only inside the chain.
- An integration adapter (EDR, scanner, CMDB, SIEM) has one target — the
  local graph — and one contract: KGCS keys plus provenance.
- Customer data never enters a repository, a published dump or a public
  instance. In the separate-databases profile this holds by construction;
  in the single-database profile it rests on procedure and on the
  public-build gate listed under *Implied work*.

Negative / cost:
- Separate databases: every cross-graph question costs a join; the server
  needs a key-resolution step and, unless a composite database is used,
  two queries; more than one standard database needs Neo4j Enterprise.
- Single database: every refresh overwrites the local layer, so the
  export, restore, re-import and re-attach procedure is mandatory and the
  local layer is unavailable while it runs; each organisation carries a
  full copy of KGCS; ATLAS references cannot be relationships; rollback
  needs a backup of the combined database.
- Dangling references after a rebuild are the local graph's problem; a
  reconciliation job is required (not specified here).
- A second set of modules (local observation vocabulary, shapes) has to be
  written before the local graph is validated with the same rigour as
  KGCS. Until then nothing enforces D4 or the disjointness rule of D1.
- On Neo4j Community the published dump cannot be loaded in either
  profile; KGCS would have to be built there with `kgcs-pipeline` (not
  verified).

Implied work (none of it done by this ADR):
- `docs/EXTENDING.md`: section "Local graph" summarising D1–D6.
- `contracts/agent-consumable-schema.md`: invariant 11 — templates may
  read local data (`USE` a local database in the separate-databases
  profile); `provenance` names the graph of every hop; vendor values are
  never confidence inputs. Additive; minor bump.
- A public-build gate, in SHACL and in the post-load checks: zero nodes
  with the local marker label.
- `BuildMetadata.buildId` in the build-metadata successor module, written
  by `kgcs-pipeline` (D3).
- `kgcs-server`: templates for both profiles (`USE`-aware for separate
  databases); local write path for agents.
- `kgcs-integrations`: inbound adapters write only to the local graph.
- A `local-observation-extension-v1.0.owl` (findings, alerts, controls)
  with its own ADR, replacing the "incident extension" placeholder of
  asset extension §11. It defines the local marker label and the shapes
  that enforce D1 rules 1–3 and D4.
- The ADR on edge classes (planned as ADR-0008, not yet written), on which
  D6 and the "no shortcut" rule at the seam depend.

## Open questions — for HC

1. **Supported editions.** Composite databases (one Cypher query across
   two databases) and more than one standard database are Neo4j Enterprise
   features, and the published dump cannot be loaded on Community. Decide
   which editions `kgcs-infra` targets for each profile before committing
   the server to two round-trips or to a composite database.
2. **Naming and tenancy.** One local database per organisation
   (`kgcs-local-<org>`), or one per environment? Does a demo local graph
   (synthetic data) get the same name scheme with a `synthetic` marker?
3. **First local module.** Which classes go into
   `local-observation-extension-v1.0`: `Finding`, `Alert`, `Control`,
   `Rule`, `Actor`? Or only `Finding` and `Alert` first?
4. **Derived edges in v1.** Keep the materialised derived edges of asset
   extension §8 from day one, or forbid them until the reconciliation job
   exists?
5. **Reconciliation policy.** On a KGCS rebuild, are dangling local
   references deleted, flagged, or kept with `kgcsBuild` frozen?
6. **Where the CPE resolver lives.** The seam of D4 row 1 needs a
   deterministic string → CPE resolver (today: cpe-ops). Is it a service the
   local graph calls, or an adapter step?
7. **Refresh cost of the single-database profile.** Not measured. A
   measurement plan against scratch databases has been drafted; its result
   decides whether the profile is practical beyond small local layers.
8. **Local key property names.** D3 uses `kgcs` plus the KGCS key property.
   Two weak points: `kgcsTechniqueId` names a SHIELD `DeceptionTechnique`,
   not an ATT&CK technique, and a node with several references of the same
   kind needs a list. The alternative is one generic pair (`kgcsKey`,
   `kgcsKeyProperty`) on a reference.
9. **ATLAS seam in the single-database profile.** D1 keeps ATLAS references
   as keys so that `atlas:AtlasBoundaryShape` stays unchanged. Allowing a
   relationship instead needs one more disjunct in that shape and the
   public-build gate as compensation; without the gate the change hides a
   boundary violation in a public build.
