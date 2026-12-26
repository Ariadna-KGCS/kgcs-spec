# ADR-0009 — Provenance on the bridge edges into ATT&CK

**Status:** Proposed (drafted 2026-12-26)
**Scope:** provenance of the five edges between ATT&CK and the standards around it: `IMPLEMENTS`, `MITIGATED_BY`, `DETECTED_BY`, `COUNTERED_BY`, `DISRUPTS`
**Deciders:** Humbert Costas
**Spec artifacts:** `ontology/extensions/derivation-provenance-v1.0.owl`, `shapes/derivation.shacl.ttl`, `docs/namespace-policy-v1.3.md`, the "v1.3" sections of `mappings/{capec,attck,d3fend,car,shield,engage}-to-owl-v1.0.md`

## Context

Some bridge edges do not state what their source states. CAPEC citations of
sub-techniques are rolled up to the parent technique. Some citations go
through revoked ATT&CK ids and are moved to the successor. And the loader
keeps edges inherited from `capec` references that sit on revoked ATT&CK
objects, which CAPEC does not declare: 2 `IMPLEMENTS` edges, measured on
graph build `kgcs-2026-11-27` (spec 1.2.1).

None of this travels with the edge, so an answer cannot say what the source
cited. D3 of ADR-0008 (*KGCS-source: a graph faithful to the sources*,
Proposed, not part of this branch) defines the edge classes of KGCS and
allows a **derived** edge (one that differs from its declaration by a rule
named in the bridge mapping) only with that provenance on it. ADR-0008 as a
whole is not yet accepted; the v1.3 answers need this part of it.

## Decision

Apply the derived class of ADR-0008 D3 to the five bridges.

**Properties.** Every `IMPLEMENTS`, `MITIGATED_BY`, `DETECTED_BY`,
`COUNTERED_BY` and `DISRUPTS` edge of a 1.3 build carries three
index-aligned string lists, one entry per declaration behind the edge
(several citations can land on one edge):

```
(capec63)-[:IMPLEMENTS {
    ruleIds:    ["declared", "subtechnique_rollup"],
    citedIds:   ["T1059",    "T1059.001"],
    declaredBy: ["CAPEC",    "CAPEC"]
}]->(t1059)
```

- `ruleIds`, a closed vocabulary: `declared`, `subtechnique_rollup`,
  `revoked_remap`, `revoked_remap+subtechnique_rollup`,
  `inherited_from_revoked`,
  `inherited_from_revoked+subtechnique_rollup`.
- `citedIds`: the ATT&CK id as the source cites it; for an inherited
  declaration, the id of the revoked object.
- `declaredBy`: `CAPEC`, `ATTCK`, `D3FEND`, `CAR`, `SHIELD` or `ENGAGE`.

An entry with `declared` is the *declared* class of ADR-0008 D3; any other
rule id marks a derivation. The edge as a whole, which may mix both, is
**Declared** if at least one of its entries is `declared`, otherwise
**Derived**. The bridge mappings say which rules each source applies. Exact
duplicate entries collapse to one, and the loader replaces the three lists on
every load (as ADR-0002 does).

An edge without the three lists comes from a build before 1.3.

**RDF form.** As in ADR-0002: one `derivation:BridgeStatement` (a subclass
of `rdf:Statement`) per annotated edge, with `derivation:ruleIds`,
`derivation:citedIds` and `derivation:declaringSources` (graph `declaredBy`)
holding `rdf:List` values.

**Validation** (`derivation:BridgeStatementShape`): the predicate is one of
the five bridges; the three lists are non-empty and of equal length; every
rule id and every declaring source is in its vocabulary; there is one
statement per edge, and the edge exists. There is **no coverage shape**: it
would raise results on the example individuals embedded in the frozen SHIELD
and ENGAGE modules. That every bridge edge of a build carries the lists is a
pipeline post-load check.

## Where this differs from ADR-0008 D3

D3 also asks a derived edge to name the KGCS-source build it refers to. That
reference is **left out**: KGCS-source does not exist yet. It is to be added
when it does.

This ADR covers the five bridges only. It does not classify the other
relationships of the graph, does not add the derivation report of ADR-0008
D4, and does not accept ADR-0008. `ADAPTED_FROM` already carries its own
provenance (ADR-0004) and is unchanged.

## Alternatives considered

**A1 — One edge per declaration** (parallel edges with scalar properties).
Rejected for the reason of ADR-0002 A1: it changes the edge counts and
double-counts paths unless every query adds `DISTINCT`.

**A2 — A boolean `derived` flag.** Rejected: it says that the edge was
rewritten, but not by which rule or from which cited id.

**A3 — Wait for KGCS-source.** Rejected: the cited id and the rule are known
to the loaders today, and without them an answer cannot tell a cited
sub-technique from a parent.

## Consequences

- **Spec:** new module, shape file, namespace `derivation:`. No frozen file
  changes; no new edge and no new hop of the causal chain.
- **Pipeline:** the loaders of ATT&CK, D3FEND, CAR, SHIELD and ENGAGE write
  the three lists. The ATT&CK loader (`load_attck.py`) writes them on
  `IMPLEMENTS`, for the CAPEC `Taxonomy_Mappings` declarations as well as for
  the ATT&CK `capec` references; the D3FEND, CAR, SHIELD and ENGAGE loaders
  write them on their own edge. CAR, SHIELD and ENGAGE also start to remap
  revoked targets (`mappings/attck-to-owl-v1.0.md`, "v1.3"), so their edge
  counts can change.
- **Agents:** an answer can show the cited id and the rule next to a hop.
- **Open:** the KGCS-source build reference; the declarations a rule drops
  are only counted (`BuildMetadata.loadCounters`), not listed.
