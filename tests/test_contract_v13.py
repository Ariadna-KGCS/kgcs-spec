"""v1.3.0 response contracts: new optional fields, closed objects stay closed."""
import json
import pytest
from jsonschema import Draft7Validator
from conftest import CONTRACTS_DIR

def load(name):
    return json.loads((CONTRACTS_DIR / name).read_text(encoding="utf-8"))

def errors(name, instance):
    return [e.message for e in Draft7Validator(load(name)).iter_errors(instance)]

OLD = {"vulnerabilities": [{"cveId": "CVE-2021-44228", "weakness": {"cweId": "CWE-917"}}]}
NEW = {"vulnerabilities": [{
    "cveId": "CVE-2021-44228", "vulnStatus": "Analyzed", "description": "x",
    "weaknesses": [{"cweId": "CWE-20", "mappingUsage": "Discouraged",
                    "sources": ["nvd@nist.gov"], "sourceRoles": ["nvd"], "types": ["Primary"]},
                   {"cweId": "CWE-917"}],
    "kev": {"dateAdded": "2021-12-10", "dueDate": "2021-12-24", "catalogVersion": "2026.11.25"},
    "epss": {"score": 0.5, "percentile": 0.9, "scoreDate": "2026-11-27", "modelVersion": "v2026.06.15"},
    "ssvc": [{"exploitation": "active", "automatable": "yes", "technicalImpact": "total",
              "timestamp": "2025-02-04T14:25:20.000Z"}],
    "applicabilitySummary": {"configurations": 1, "criteria": 356, "platforms": 1836}}],
  "matchedPlatforms": ["cpe:2.3:a:apache:log4j:2.14.1:-:*:*:*:*:*:*"],
  "truncation": [{"field": "vulnerabilities", "total": 9, "returned": 1}]}

# Every optional field of the new objects, with values a conforming graph can hold.
FULL = {"vulnerabilities": [{
    "cveId": "CVE-2021-44228",
    "weaknesses": [{"cweId": "CWE-917", "name": "x", "abstraction": "Base",
                    "mappingUsage": "Allowed-with-Review",
                    "sources": ["134c704f-9b21-4f2e-91b3-4a467353bcc0"],
                    "sourceRoles": ["adp"], "types": ["Secondary"]}],
    "kev": {"dateAdded": "2021-12-10", "dueDate": "2021-12-24", "catalogVersion": "2026.11.25",
            "requiredAction": "x", "knownRansomwareCampaignUse": "Known", "forensicTriage": "No",
            "vendorProject": "Apache", "product": "Log4j2", "vulnerabilityName": "x",
            "shortDescription": "x", "notes": "", "cwes": ["CWE-20", "CWE-917"],
            "dateReleased": "2026-11-25T18:58:16.502Z"},
    "epss": {"score": 1, "percentile": 0, "scoreDate": "2026-11-27", "modelVersion": "v2026.06.15",
             "scoreTimestamp": "2026-11-27T12:00:21Z"},
    "ssvc": [{"exploitation": "poc", "automatable": "no", "technicalImpact": "partial",
              "timestamp": "2024-09-12T17:22:46+00:00", "version": "2.0.3",
              "role": "CISA Coordinator", "source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
              "sourceRole": "adp"}]}]}

@pytest.mark.parametrize("instance", [OLD, NEW], ids=["graph-1.2.1", "graph-1.3"])
def test_systems_accepts(instance):
    assert errors("systems-response.json", instance) == []

def test_systems_accepts_every_optional_field():
    assert errors("systems-response.json", FULL) == []

def test_systems_stays_closed():
    bad = {"vulnerabilities": [{"cveId": "CVE-2021-44228", "riskScore": 9}]}
    assert errors("systems-response.json", bad)

ADAPT = {"atlas_id": "AML.T0001", "name": "x", "via_technique": "T1595",
         "source_field": "attack-reference", "mapping_usages": ["Discouraged"]}
OFF_OLD = {"techniques": [{"id": "T1499"}]}
OFF_NEW = {"techniques": [], "weaknesses": [{"weakness_id": "CWE-917", "mapping_usage": "Allowed",
           "reaches": "weakness"}], "atlas_adaptations": [ADAPT]}
DEF_OLD = {"mitigations": [], "detections": [], "deceptions": [], "engagements": []}
DEF_NEW = dict(DEF_OLD, mitigations=[{"d3fendId": "D3-PA", "via_subtechnique": "T1027.001",
               "citation": "unknown"}], coverage=[dict(DEF_OLD, technique_id="T1027")],
               atlas_adaptations=[ADAPT])

@pytest.mark.parametrize("name,instance", [
    ("offensive-response.json", OFF_OLD), ("offensive-response.json", OFF_NEW),
    ("defensive-response.json", DEF_OLD), ("defensive-response.json", DEF_NEW)])
def test_attack_and_defence_accept(name, instance):
    assert errors(name, instance) == []

def test_atlas_is_not_a_path_hop():
    bad = {"techniques": [], "attack_paths": [{"weakness_id": "CWE-20",
           "attack_pattern_id": "CAPEC-1", "technique_id": "AML.T0001", "mapping_type": "direct"}]}
    assert errors("offensive-response.json", bad)

def test_shared_definitions_are_identical():
    off, dfn, sysd = (load(n) for n in ("offensive-response.json",
                      "defensive-response.json", "systems-response.json"))
    assert off["definitions"]["atlasAdaptation"] == dfn["definitions"]["atlasAdaptation"]
    assert off["definitions"]["truncationNote"] == dfn["definitions"]["truncationNote"] \
        == sysd["definitions"]["truncationNote"]

# Every optional field of the new objects, with values a conforming graph can hold.
RULE_IDS = ["declared", "subtechnique_rollup", "revoked_remap", "revoked_remap+subtechnique_rollup",
            "inherited_from_revoked", "inherited_from_revoked+subtechnique_rollup"]
USAGES = ["Allowed", "Allowed-with-Review", "Discouraged", "Prohibited"]
FULL_ADAPTS = [dict(ADAPT, atlas_id="AML.T0091.000", maturity=m, via_technique="T1550",
                    via_subtechnique="T1550.004", mapping_usages=USAGES)
               for m in ("Feasible", "Demonstrated", "Realized")]
TRUNCATION = [{"field": "x", "total": 9, "returned": 1}]
OFF_FULL = {"techniques": [],
    "attack_paths": [{"weakness_id": "CWE-917", "attack_pattern_id": "CAPEC-242",
                      "technique_id": "T1059", "mapping_type": "direct",
                      "mapping_usage": "Prohibited", "cited_attack_ids": ["T1059.001"] * 6,
                      "rule_ids": RULE_IDS}],
    "weaknesses": [{"weakness_id": "CWE-917", "mapping_usage": u, "reaches": r,
                    "attack_pattern_ids": ["CAPEC-242"]}
                   for u, r in zip(USAGES, ["technique", "attack_pattern", "weakness", "technique"])],
    "atlas_adaptations": FULL_ADAPTS, "truncation": TRUNCATION}

REF = {"id": "D3-PA", "via_subtechnique": "T1027.001", "citation": "sibling"}
ROOT_ITEMS = {"mitigations": {"d3fendId": "D3-PA"}, "detections": {"analyticId": "CAR-2020-04-001"},
              "deceptions": {"techniqueId": "DTE0001"}, "engagements": {"activityId": "EAC0002"}}
DEF_FULL = dict(
    {name: [dict(item, via_subtechnique="T1027.001", citation=c)
            for c in ("cited", "sibling", "unknown")] for name, item in ROOT_ITEMS.items()},
    coverage=[dict({name: [REF, {"id": "x"}] for name in ROOT_ITEMS}, technique_id="T1027"),
              {"technique_id": "T1027.001"}],
    atlas_adaptations=FULL_ADAPTS, truncation=TRUNCATION)

@pytest.mark.parametrize("name,instance", [
    ("offensive-response.json", OFF_FULL), ("defensive-response.json", DEF_FULL)],
    ids=["offensive", "defensive"])
def test_attack_and_defence_accept_every_optional_field(name, instance):
    assert errors(name, instance) == []

def covered(name, ref):
    return dict(DEF_OLD, coverage=[{"technique_id": "T1027", name: [ref]}])

@pytest.mark.parametrize("name", ROOT_ITEMS)
def test_coverage_references(name):
    assert errors("defensive-response.json", covered(name, REF)) == []
    assert errors("defensive-response.json", covered(name, dict(REF, name="x")))
    assert errors("defensive-response.json", covered(name, {"citation": "cited"}))

def test_coverage_reference_has_its_own_coverage_level():
    ref = {"id": "CAR-2020-04-001", "via_subtechnique": "T1027.001", "coverageLevel": "Moderate"}
    assert errors("defensive-response.json", covered("detections", ref)) == []

@pytest.mark.parametrize("bad", [
    {"weaknesses": [{"weakness_id": "CWE-20", "reaches": "weakness", "score": 1}]},
    {"weaknesses": [{"weakness_id": "CWE-20"}]},
    {"atlas_adaptations": [dict(ADAPT, confidence=1)]},
    {"atlas_adaptations": [{k: v for k, v in ADAPT.items() if k != "source_field"}]},
    {"truncation": [{"field": "techniques", "total": 9}]}],
    ids=["weakness-key", "weakness-reaches", "atlas-key", "atlas-source", "truncation"])
def test_offensive_new_objects_stay_closed(bad):
    assert errors("offensive-response.json", dict(bad, techniques=[]))

@pytest.mark.parametrize("entry", [
    {"technique_id": "T1027", "score": 1}, {"mitigations": [REF]}],
    ids=["unknown-key", "no-technique-id"])
def test_coverage_entry_stays_closed(entry):
    assert errors("defensive-response.json", dict(DEF_OLD, coverage=[entry]))

def test_full_chain_parts_validate_against_their_own_contracts():
    example = load("full-chain-response.json")["examples"][0]
    assert errors("full-chain-response.json", example) == []
    for part in ("systems", "offensive", "defensive"):
        assert errors(f"{part}-response.json", example[part]) == []

def test_full_chain_without_defence_is_valid():
    assert errors("full-chain-response.json", {"systems": OLD, "offensive": OFF_NEW}) == []

@pytest.mark.parametrize("bad", [
    {"offensive": OFF_NEW}, {"systems": OLD, "atlas": {}}, {"systems": OLD, "defensive": []}],
    ids=["no-systems", "unknown-part", "part-not-object"])
def test_full_chain_stays_closed(bad):
    assert errors("full-chain-response.json", bad)

def test_atlas_technique():
    ok = {"techniques": [{"atlas_id": "AML.T0001", "name": "x", "kind": "technique",
          "adapted_from": {"attack_id": "T1595", "source_field": "attack-reference"}}]}
    assert errors("atlas-response.json", ok) == []
    assert errors("atlas-response.json", {"techniques": [{"atlas_id": "T1595", "name": "x", "kind": "technique"}]})

# Every optional field, with every value of the ATLAS vocabularies (shapes/atlas.shacl.ttl).
ATLAS_TECHNIQUE = {"atlas_id": "AML.T0091.001", "name": "x", "kind": "subtechnique"}
ATLAS_TACTIC = {"atlas_id": "AML.TA0015", "name": "x"}
ATLAS_MITIGATION = {"atlas_id": "AML.M0019", "name": "x", "description": "x",
    "categories": ["Policy", "Technical - AI", "Technical - Cyber"],
    "lifecycle_phases": ["Business and Data Understanding", "Data Preparation",
                         "AI Model Engineering", "AI Model Evaluation", "Deployment",
                         "Monitoring and Maintenance"]}
ADAPTED_FROM = {"attack_id": "T1550.004", "source_field": "attack-reference",
                "attack_reference_url": "https://attack.mitre.org/techniques/T1550/004"}
ATLAS_FULL = {"truncation": TRUNCATION, "techniques": [
    dict(ATLAS_TECHNIQUE, description="x", maturity=m,
         platforms=["Enterprise", "Predictive AI", "Generative AI", "Agentic AI"],
         parent_id="AML.T0091", tactics=[ATLAS_TACTIC], mitigations=[ATLAS_MITIGATION],
         adapted_from=ADAPTED_FROM)
    for m in ("Feasible", "Demonstrated", "Realized")] + [
    {"atlas_id": "AML.T0091", "name": "x", "kind": "technique",
     "subtechnique_ids": ["AML.T0091.000", "AML.T0091.001"],
     "adapted_from": {"attack_id": "T1550", "source_field": "attack-reference",
                      "attack_reference_url": "https://attack.mitre.org/techniques/T1550/"}}]}

def test_atlas_accepts_every_optional_field():
    assert errors("atlas-response.json", ATLAS_FULL) == []

@pytest.mark.parametrize("change", [
    {"score": 1}, {"kind": "tactic"}, {"maturity": "realized"}, {"platforms": ["Cloud"]},
    {"parent_id": "AML.T0091.000"}, {"subtechnique_ids": ["AML.T0091"]},
    {"tactics": [{"atlas_id": "TA0008"}]}, {"tactics": [dict(ATLAS_TACTIC, score=1)]},
    {"mitigations": [{"atlas_id": "M1017"}]}, {"mitigations": [dict(ATLAS_MITIGATION, score=1)]},
    {"mitigations": [{"atlas_id": "AML.M0019", "categories": ["Technical"]}]},
    {"mitigations": [{"atlas_id": "AML.M0019", "lifecycle_phases": ["Operation"]}]},
    {"adapted_from": {"attack_id": "T1550"}},
    {"adapted_from": dict(ADAPTED_FROM, score=1)},
    {"adapted_from": dict(ADAPTED_FROM, attack_reference_url="https://example.org/T1550")}])
def test_atlas_rejects(change):
    assert errors("atlas-response.json", {"techniques": [dict(ATLAS_TECHNIQUE, **change)]})

@pytest.mark.parametrize("bad", [{"techniques": [], "atlas_adaptations": []}, {"truncation": []}],
    ids=["unknown-root-key", "no-techniques"])
def test_atlas_root_stays_closed(bad):
    assert errors("atlas-response.json", bad)

def test_atlas_truncation_note_is_the_shared_definition():
    assert load("atlas-response.json")["definitions"]["truncationNote"] \
        == load("systems-response.json")["definitions"]["truncationNote"]

def req(intent, payload, **extra):
    return {"version": "1.0", "correlation_id": "550e8400-e29b-41d4-a716-446655440000",
            "agent": "master", "intent": intent, "payload": payload, **extra}

@pytest.mark.parametrize("instance", [
    req("atlas_lookup", {"atlasId": "AML.T0001"}), req("atlas_lookup", {"search": "prompt"}),
    req("attack_path", {"cweIds": ["CWE-20", "CWE-917"]}),
    req("coverage_map", {"attackIds": ["T1027", "T1499"]}),
    req("vuln_lookup", {"cveId": "CVE-2021-44228"},
        constraints={"include_applicability": True, "limit": 10, "offset": 10})])
def test_request_accepts(instance):
    assert errors("request-schema.json", instance) == []

@pytest.mark.parametrize("instance", [
    req("atlas_lookup", {}), req("attack_path", {"cweIds": []}),
    req("vuln_lookup", {"cveId": "CVE-2021-44228"}, constraints={"limit": 0})])
def test_request_rejects(instance):
    assert errors("request-schema.json", instance)

# Valid under the 1.2.1 schema, where payload is open: a new key must not narrow these.
@pytest.mark.parametrize("instance", [
    req("attack_path", {"cveId": "CVE-2021-44228"}), req("attack_path", {"cweId": "CWE-917"}),
    req("attack_path", {"cweId": "CWE-917", "cweIds": "x"}),
    req("coverage_map", {"attackId": "T1027.001"}),
    req("coverage_map", {"attackId": "T1027", "attackIds": []})],
    ids=["cve", "cwe", "cwe-extra-key", "attack-id", "attack-id-extra-key"])
def test_request_still_accepts(instance):
    assert errors("request-schema.json", instance) == []

@pytest.mark.parametrize("instance", [
    req("atlas_lookup", {"atlasId": "AML.T0091.000"}, agent="atlas"),
    req("atlas_lookup", {"search": "abc"}), req("atlas_lookup", {"search": "x" * 100}),
    req("vuln_lookup", {"cveId": "CVE-2021-44228"}, constraints={"limit": 500, "offset": 0})],
    ids=["atlas-agent", "search-min", "search-max", "paging-bounds"])
def test_request_accepts_bounds(instance):
    assert errors("request-schema.json", instance) == []

@pytest.mark.parametrize("intent,payload", [
    ("atlas_lookup", {"atlasId": "T1027"}),
    ("atlas_lookup", {"atlasId": "T1027", "search": "prompt"}),
    ("atlas_lookup", {"search": "ab"}), ("atlas_lookup", {"search": "x" * 101}),
    ("attack_path", {"cweIds": ["917"]}), ("attack_path", {"cweIds": "CWE-917"}),
    ("coverage_map", {}), ("coverage_map", {"attackIds": []}),
    ("coverage_map", {"attackIds": ["TA0001"]}),
    ("coverage_map", {"attackId": "TA0001", "attackIds": ["T1027"]})])
def test_request_rejects_payload(intent, payload):
    assert errors("request-schema.json", req(intent, payload))

@pytest.mark.parametrize("constraints", [
    {"limit": 501}, {"offset": -1}, {"include_applicability": "yes"}, {"page": 2}])
def test_request_rejects_constraints(constraints):
    assert errors("request-schema.json",
                  req("vuln_lookup", {"cveId": "CVE-2021-44228"}, constraints=constraints))

def envelope(**extra):
    return {"version": "1.0", "correlation_id": "550e8400-e29b-41d4-a716-446655440000",
            "status": "empty", "data": {}, "provenance": [],
            "confidence": {"value": 0, "basis": "NO_MATCH"}, **extra}

TRACE = {"build": {"specVersion": "1.2.1", "buildTimestamp": "2026-11-27T00:00:00Z"},
         "templates": [{"id": "T_OFF_01", "version": "2", "parameters": {"cweIds": ["CWE-20"]}}],
         "hops": [{"type": "CAUSED_BY", "from": "CVE-2021-44228", "to": "CWE-20"}], "hops_total": 1}

BRIDGE = {"ruleIds": RULE_IDS,
          "citedIds": ["T1059"] * len(RULE_IDS),
          "declaredBy": ["CAPEC", "ATTCK", "D3FEND", "CAR", "SHIELD", "ENGAGE"]}

def bridge_errors(instance):
    definition = load("agent-consumable-schema.json")["definitions"]["BridgeEdgeProperties"]
    return [e.message for e in Draft7Validator(definition).iter_errors(instance)]

def test_bridge_edge_properties():
    definition = load("agent-consumable-schema.json")["definitions"]["BridgeEdgeProperties"]
    assert bridge_errors(BRIDGE) == []
    assert bridge_errors(definition["examples"][0]) == []

@pytest.mark.parametrize("bad", [
    dict(BRIDGE, ruleIds=["inferred"]), dict(BRIDGE, declaredBy=["NVD"]),
    dict(BRIDGE, citedIds=[]), dict(BRIDGE, sources=["x"]),
    {k: v for k, v in BRIDGE.items() if k != "citedIds"}],
    ids=["rule-id", "declarer", "empty-list", "unknown-key", "missing-list"])
def test_bridge_edge_properties_rejects(bad):
    assert bridge_errors(bad)

def test_envelope_with_and_without_trace():
    assert errors("agent-consumable-schema.json", envelope()) == []
    assert errors("agent-consumable-schema.json", envelope(trace=TRACE)) == []
    assert errors("agent-consumable-schema.json", envelope(trace={"templates": []}))

# Every optional field of the trace, with values a conforming graph can hold.
BUILD_FULL = {"specVersion": "1.3.0", "buildTimestamp": "2026-11-27T00:00:00.123456789",
              "pipelineCommit": "0a1b2c3",
              "sourceSnapshots": [f"{s}=x" for s in ("CPE", "CVE", "CVSS", "CWE", "CAPEC",
                                  "D3FEND", "CAR", "SHIELD", "ENGAGE")] + [
                  "ATTCK=download:2026-09-06;modified-max:2026-08-04", "KEV=2026.09.25",
                  "EPSS=2026-09-27;model:v2026.06.15", "ATLAS=2026.09"]}
HOP = {"type": "CAUSED_BY", "from": "CVE-2021-44228", "to": "CWE-20",
       "properties": {"sources": ["nvd@nist.gov"], "sourceRoles": ["nvd"], "types": ["Primary"]}}
TRACE_FULL = dict(TRACE, build=BUILD_FULL, hops=[HOP], hops_total=500)

def test_envelope_accepts_every_optional_trace_field():
    assert errors("agent-consumable-schema.json", envelope(trace=TRACE_FULL)) == []

TEMPLATE = TRACE["templates"][0]

@pytest.mark.parametrize("change", [
    {"score": 1}, {"hops_total": -1}, {"build": dict(BUILD_FULL, score=1)},
    {"build": {"specVersion": "1.3.0"}}, {"build": dict(BUILD_FULL, specVersion="1.3")},
    {"build": dict(BUILD_FULL, pipelineCommit="0A1B2C3")},
    {"build": dict(BUILD_FULL, sourceSnapshots=["NVD=x"])},
    {"templates": [dict(TEMPLATE, cypher="x")]},
    {"templates": [{"id": "T_OFF_01", "version": "2"}]},
    {"templates": [dict(TEMPLATE, parameters=[])]},
    {"hops": [dict(HOP, score=1)]}, {"hops": [{"type": "CAUSED_BY", "from": "CVE-2021-44228"}]},
    {"hops": [dict(HOP, properties=[])]}],
    ids=["trace-key", "hops-total", "build-key", "build-timestamp", "spec-version", "commit",
         "snapshot-source", "template-key", "template-parameters", "parameters-type",
         "hop-key", "hop-to", "properties-type"])
def test_trace_rejects(change):
    assert errors("agent-consumable-schema.json", envelope(trace=dict(TRACE_FULL, **change)))
