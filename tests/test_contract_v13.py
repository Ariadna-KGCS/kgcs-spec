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
