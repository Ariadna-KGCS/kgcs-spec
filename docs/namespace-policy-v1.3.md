# 🌐 Namespace Policy v1.3

Supersedes `namespace-policy-v1.2.md` additively: every v1.0, v1.1 and v1.2
namespace and rule is unchanged; v1.3 registers one extension namespace, for
the provenance of the bridge edges into ATT&CK (ADR-0009). v1.2 stays frozen
and remains the reference for every v1.2 artifact.

## 1. Core and Standard Namespaces

Unchanged from v1.2. v1.3 adds no standard namespace.

## 2. Extension Namespaces

The v1.2 table is unchanged. v1.3 adds:

| Extension | Namespace | Prefix | Since |
| --- | --- | --- | --- |
| Derivation provenance | `http://www.motherhacker.me/kgcs/ontology/derivation#` | `derivation:` | v1.3 |

Declared by `ontology/extensions/derivation-provenance-v1.0.owl` (ontology IRI
`derivation:DerivationProvenanceOntology`), which declares
`derivation:BridgeStatement` and its three list properties; the shape-graph
prefix node `derivation:DerivationShapesPrefixes` lives in the same namespace.
The module is in `extensions/` because it annotates edges of several
standards. It declares no term in `kgcs:` or in a standard namespace, and no
module imports it.

## 3. Rule Engine Namespace (Non-OWL)

Unchanged from v1.0 (`http://kgcs.motherhacker.me/rules#`, prefix `rule:`).

---

Namespace policy v1.3 is frozen once spec v1.3.0 is tagged.
