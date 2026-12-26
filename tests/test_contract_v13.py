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
