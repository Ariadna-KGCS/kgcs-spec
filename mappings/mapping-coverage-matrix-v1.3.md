# Mapping Coverage Matrix v1.3

Purpose: quick audit view of schema-to-OWL mapping coverage for ETL implementation and tests.

Supersedes `mapping-coverage-matrix-v1.2.md` (kept frozen). v1.3 adds the CVE
enrichment module (`vulnStatus` and the English description), the provenance
of the five bridge edges into ATT&CK (ADR-0009, Proposed), the load counters
of the build metadata with their vocabulary, the CWE 5.0 vocabulary values and
new **Exclusions** rows. Every v1.2 row is carried over unchanged unless
marked *(v1.3)*. A v1.3 row marked **planned (loader)** waits for the pipeline
release that pins spec 1.3.0.

Status legend:

- implemented: mapped to a declared OWL term; the graph loader writes it
- partial: mapped but requires ETL rule logic or derived key generation
- planned: identified but intentionally deferred; no OWL term declared
- planned (loader): OWL term and shape exist; the loader does not write it yet
- excluded: deliberately out of scope for this release (see Exclusions)
- external: mapped to a vocabulary outside KGCS (`rdfs:`, `dct:`); not a KGCS term and not constrained by the shapes

## CPE + CPEMatch

Unchanged from v1.0 (18 rows, all implemented). Target module
`cpe-ontology-v1.0.owl`; identity keys `cpe:cpeUri`, `cpe:cpeNameId`,
`cpe:matchCriteriaId`; expansion edge `cpe:matchesPlatform` (`MATCHES_PLATFORM`).

## CVE

| Source Field | Required in Source | Target OWL Term(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| `cve.id` | yes | `cve:cveId` | implemented | Vulnerability stable ID |
| `cve.published` | yes | `cve:published` | implemented | `xsd:dateTime` (shape aligned in v1.1) |
| `cve.lastModified` | yes | `cve:lastModified` | implemented | |
| `cve.sourceIdentifier` | no | `cve:source` | implemented | |
| `cve.vulnStatus` | yes | `cve:vulnStatus` | planned (loader) *(v1.3)* | `cve-enrichment-v1.0.owl`; verbatim, 7-value vocabulary; required by `cve.shacl.ttl` v1.3 |
| `cve.descriptions[]` with `lang` = `en` | yes | `cve:description` | planned (loader) *(v1.3)* | literal and uncut; exactly one per Vulnerability; other languages excluded (see Exclusions) |
| `cve.configurations[].nodes[].cpeMatch[]` | no | `cve:affects` | implemented (projection) | Compatibility projection over non-negated `vulnerable = true` leaves; the full expression is the applicability layer below |
| `cve.references[]` | yes | `cve:references` | partial | Reference node key strategy still implementation-defined (`cve-to-owl-v1.0.md`) |
| `cve.references[].url` | yes | `cve:referenceUrl` | implemented | Declared by `graph-labels-v1.0.owl` (v1.1) |
| `cve.metrics.ssvcV203[]` | no | see **SSVC** below | planned (loader) *(v1.2)* | Was silently ignored by `load_cvss.py` (reads `cvssMetric*` only); 38,126 ADP entries in the 2024 file alone |

## CVE applicability layer (`cve-applicability-v1.0.owl`, v1.1)

| Source Field | Required in Source | Target OWL Term(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| `configurations[i]` | no | `cve:VulnerabilityConfiguration`, `cve:has_configuration` | implemented | key `cve:vcId` = `<cveId>::CFG::<i>` |
| `configurations[i].operator` / `.negate` | no | `cve:operator`, `cve:negate` | implemented | verbatim; logic evaluated in ETL only |
| `configurations[i].nodes[j]` | no | `cve:VulnerabilityConfigurationNode`, `cve:has_node` | implemented | key `cve:vcnId` = `<vcId>::NODE::<j>`; exactly one parent |
| `nodes[j].operator` / `.negate` | no | `cve:operator`, `cve:negate` | implemented | |
| `nodes[j].cpeMatch[k].matchCriteriaId` | yes | `cve:matches_criteria` | implemented | graph `MATCHES_CRITERIA {vulnerable, matchIndex}` |
| `nodes[j].cpeMatch[k].vulnerable` | yes | `cve:matches_vulnerable_criteria` / `cve:matches_context_criteria` | implemented | RDF form of the edge flag (sub-properties) |
| `i`, `j` | derived | `cve:configIndex`, `cve:nodeIndex` | implemented | document order |

## CAUSED_BY provenance (`cve-weakness-provenance-v1.0.owl`, v1.1, ADR-0002)

| Source Field | Required in Source | Target OWL Term(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| `weaknesses[].description[].value` | yes | `kgcs:caused_by`; reified as `cve:CausedByStatement` | implemented (edge) / planned (statement) | graph `CAUSED_BY`, exactly one edge per (CVE, CWE) pair; 331,107 on `kgcs-v11` (2026-09-27), unchanged |
| `weaknesses[].source` | yes | `cve:weaknessSources` | implemented *(v1.2 status update)* | edge property `sources`, string list, verbatim; written by the Q5 `load_cwe.py` (`kgcs-v11`: 0 edges without provenance) |
| derived from `weaknesses[].source` | derived | `cve:weaknessSourceRoles` | implemented *(v1.2 status update)* | edge property `sourceRoles`: `nvd` / `adp` (`134c704f-9b21-4f2e-91b3-4a467353bcc0`, CISA ADP) / `cna`; 38,463 edges with role `adp` on `kgcs-v11` |
| `weaknesses[].type` | yes | `cve:weaknessTypes` | implemented *(v1.2 status update)* | edge property `types`: `Primary` / `Secondary`; the three lists are index-aligned, equal length |

## Decision extension (`decision-extension-v1.0.owl`, v1.2, ADR-0003)

Three leaf classes adhered to `kgcs:Vulnerability`; no row below creates an
edge to any class of the causal chain. Loader status: **planned (loader)**
throughout — session Q18 writes `load_kev.py`, `load_epss.py`,
`load_ssvc.py`. Field-level detail: `kev-to-owl-v1.0.md`,
`epss-to-owl-v1.0.md`, `ssvc-to-owl-v1.0.md`.

### KEV (CISA `known_exploited_vulnerabilities.json`, schema verified 2026-09-27)

| Source Field | Required in Source | Target OWL Term(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| `vulnerabilities[]` entry | — | `kev:KevEntry`, `kev:has_kev_entry` | planned (loader) | graph `KevEntry`, `HAS_KEV_ENTRY`; exactly one per CVE; refreshed in place |
| `cveID` | yes | `kev:cve_id` | planned (loader) | key (`cveId`, unique on the label); CISA pattern `^CVE-[0-9]{4}-[0-9]{4,19}$` |
| `vendorProject`, `product`, `vulnerabilityName`, `shortDescription`, `requiredAction` | yes | `kev:vendor_project`, `kev:product`, `kev:vulnerability_name`, `kev:short_description`, `kev:required_action` | planned (loader) | verbatim |
| `dateAdded`, `dueDate` | yes | `kev:date_added`, `kev:due_date` | planned (loader) | `xsd:date`; graph keeps `YYYY-MM-DD` strings |
| `knownRansomwareCampaignUse` | no | `kev:known_ransomware_campaign_use` | planned (loader) | `Known` / `Unknown`; absence is a Warning |
| `forensicTriage` | no | `kev:forensic_triage` | planned (loader) | `Yes` / `No` (BOD 26-04; 2026 field) |
| `notes` | no | `kev:notes` | planned (loader) | verbatim, unparsed |
| `cwes[]` | no | `kev:cwes` | planned (loader) | string list on the entry; **never `CAUSED_BY`** (ADR-0003 A4 rejected; Open question 2) |
| file `catalogVersion`, `dateReleased` | yes | `kev:catalog_version`, `kev:date_released` | planned (loader) | copied onto every entry; refresh provenance |
| file `title`, `count` | yes | — | excluded | `count` is a loader check only |

### EPSS (FIRST daily CSV, file of 2026-09-27 verified)

| Source Field | Required in Source | Target OWL Term(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| one CSV row | — | `epss:EpssScore`, `epss:has_epss` | planned (loader) | graph `EpssScore`, `HAS_EPSS`; one per CVE per score date; append-only |
| derived key | n/a | `epss:epss_id` | planned (loader) | `<cve>::EPSS::<scoreDate>` (`epssId`, unique) |
| column `cve` | yes | `epss:cve_id` | planned (loader) | verbatim |
| column `epss` | yes | `epss:score` | planned (loader) | decimal [0, 1], verbatim precision; a published datum, never derived from |
| column `percentile` | yes | `epss:percentile` | planned (loader) | decimal [0, 1] |
| header `score_date` | yes (since v2022.01.01) | `epss:score_date` (date part), `epss:score_timestamp` (verbatim) | planned (loader) | part of the key; files before 2022-02-04 have no header and are excluded |
| header `model_version` | yes | `epss:model_version` | planned (loader) | travels with every node; versions are not comparable |
| API fields `cve`, `epss`, `percentile`, `date` | — | same terms | excluded | the loader reads the CSV; the API is a check, not a source |

### SSVC (NVD `metrics.ssvcV203[]`, raw 2024 and 2026 files verified)

| Source Field | Required in Source | Target OWL Term(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| `ssvcV203[]` entry with `source` in the declared ADP list | — | `ssvc:SsvcDecision`, `ssvc:has_ssvc` | planned (loader) | graph `SsvcDecision`, `HAS_SSVC`; one per CVE per timestamp; exact duplicates collapse |
| derived key | n/a | `ssvc:ssvc_id` | planned (loader) | `<cveId>::SSVC::<timestamp>` (`ssvcId`, unique; timestamp verbatim) |
| `ssvcData.id` | no (always present on ADP entries) | `ssvc:cve_id` | planned (loader) | equals the owning CVE |
| `ssvcData.version` | yes | `ssvc:version` | planned (loader) | closed to `2.0.3` |
| `ssvcData.timestamp` | no (always present on ADP entries) | `ssvc:timestamp` | planned (loader) | `xsd:dateTime`, two lexical forms, verbatim |
| `ssvcData.options[].exploitation` / `.automatable` / `.technicalImpact` | yes | `ssvc:exploitation`, `ssvc:automatable`, `ssvc:technical_impact` | planned (loader) | `{none, poc, active}`, `{no, yes}`, `{partial, total}` |
| `ssvcData.role` | yes | `ssvc:role` | planned (loader) | verbatim (`CISA Coordinator`) |
| `source` | yes | `ssvc:source` | planned (loader) | verbatim NVD source identifier |
| derived from `source` | derived | `ssvc:source_role` | planned (loader) | ADR-0002 rule; v1.2 admits `adp` only |
| entries by non-ADP sources (`9119a7d8-…` CISA-as-CNA; CNA-role entries without timestamp) | — | — | excluded | dropped and counted per source (ADR-0003 Open question 1) |
| `ssvcData.computed`, `decisionTree`, `decisionTreeUrl`, `generator`, `$schema` | no | — | excluded | optional in the SSVC schema; absent from every NVD entry verified |

## CWE

| Source Field | Required in Source | Target OWL Term(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| CWE ID | yes | `cwe:cweId` | implemented | Weakness stable ID |
| `@Abstraction` | no | `cwe:abstraction` | implemented | Pillar/Class/Base/Variant/Compound |
| `Related_Attack_Patterns` | no | `kgcs:exploited_by` | implemented | graph `DEMONSTRATED_BY` (Weakness → AttackPattern), written by `load_capec.py` from CAPEC `Related_Weaknesses` |

### CWE enrichment (`cwe-enrichment-v1.0.owl`, v1.1)

Implemented by the Q6 `load_cwe.py` and present on `kgcs-v11` (14 Weakness
properties, `description` on every Weakness; 2026-09-27) *(v1.2 status
update; v1.1 listed these rows as planned (loader))*.

| Source Field | Required in Source | Target OWL Term(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| `Description` | yes | `cwe:description` | implemented | |
| `Extended_Description` | no | `cwe:extended_description` | implemented | StructuredText flattened |
| `Mapping_Notes/Usage` | yes | `cwe:mapping_usage` | implemented | enum (4) |
| `Mapping_Notes/Reasons/Reason/@Type` | no | `cwe:mapping_reasons` | implemented | enum (14) *(v1.3)*, multi-valued; `Frequently-Resultant` and `Grouping` come from the CWE 5.0 catalog |
| `@Structure` | yes | `cwe:structure` | implemented | enum (3) |
| `@Status` | yes | `cwe:status` | implemented | enum (6) |
| `Alternate_Terms/Alternate_Term/Term` | no | `cwe:alternate_terms` | implemented | terms only |
| `Likelihood_Of_Exploit` | no | `cwe:likelihood_of_exploit` | implemented | enum (4) |
| `Functional_Areas/Functional_Area` | no | `cwe:functional_areas` | implemented | enum (20) |
| `Affected_Resources/Affected_Resource` | no | `cwe:affected_resources` | implemented | enum (5) |
| `Modes_Of_Introduction/Introduction/Phase` | no | `cwe:modes_of_introduction` | implemented | enum (17), deduplicated |
| `Weakness_Ordinalities/Weakness_Ordinality/Ordinality` | no | `cwe:ordinalities` | implemented | enum (3) |

### CWE consequences (`cwe-consequences-v1.0.owl`, v1.1, ADR-0001)

Implemented by the Q6 loaders: 2,051 `Consequence` nodes on `kgcs-v11`
(CWE 1,237 + CAPEC 814) *(v1.2 status update)*.

| Source Field | Required in Source | Target OWL Term(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| `Common_Consequences/Consequence` | no | `cwe:Consequence`, `cwe:has_consequence` | implemented | one sub-node per record; key `cwe:consequence_id` = `<cweId>-C<ordinal>` |
| `Consequence/Scope` | yes | `cwe:scope` | implemented | 1..N inside the record |
| `Consequence/Impact` | yes | `cwe:technical_impact` | implemented | 1..N; 27-value CWE vocabulary *(v1.3: `DoS: Prevent Access` and `Undefined Behavior`, from the CWE 5.0 catalog)*, never merged with CAPEC |
| `Consequence/Likelihood` | no | `cwe:consequence_likelihood` | implemented | |
| `Consequence/Note` | no | `cwe:consequence_note` | implemented | flattened |

## CVSS

| Source Field | Required in Source | Target OWL Term(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| `metrics.cvssMetric*.cvssData.baseScore` | yes (per score entry) | `cvss:baseScore` | implemented | 0.0–10.0 |
| `cvssData.version` or metric discriminator | yes | `cvss:version` | implemented | enum 2.0 / 3.0 / 3.1 / 4.0, never merged |
| derived score key | n/a | `cvss:scoreId` | implemented | `<cveId>_<version>` (pattern enforced by `cvss.shacl.ttl`) |
| CVE-to-score linkage | n/a | `cvss:hasScore` | implemented | graph `HAS_SCORE`; one Score node per source score entry, no duplicate version per CVE (post-load check) |
| `metrics.cvssMetric*[].source` / `.type` | yes | — | planned | `load_cvss.py` prefers the `Primary` entry and discards CNA secondary scores: the one hop without the ADR-0002 double provenance (candidate ADR, phase C). *(v1.3)* The entries not selected are counted in `CVSS.entries_not_selected` |

## CAPEC

| Source Field | Required in Source | Target OWL Term(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| `@ID` | yes | `capec:capecId` | implemented | graph value `CAPEC-<n>` (patterned string); OWL v1.0 range `xsd:integer` is the recorded deviation |
| `@Name` | yes | `capec:name` | implemented | |
| `@Abstraction`, `@Status` | yes | `capec:abstraction`, `capec:status` | implemented | Q6 loader writes `abstraction`, `typicalSeverity`, `attackLikelihood` *(v1.2 status update)* |
| `Related_Weaknesses` | yes | `kgcs:exploited_by` (inverse direction) | implemented | graph `DEMONSTRATED_BY` from Weakness |
| `Related_Attack_Patterns` (ChildOf) | no | `capec:childOf` | implemented | graph `CHILD_OF` (AttackPattern → AttackPattern); 533 on `kgcs-v11` after the Q5 ordering fix |
| `Taxonomy_Mappings` (ATT&CK) | no | `kgcs:implemented_as` | implemented | graph `IMPLEMENTS` (AttackPattern → Technique), written by `load_attck.py`; v1.1 revoked/deprecated rule applied (244 edges on `kgcs-v11`) |
| `Consequences/Consequence` | no | `capec:Consequence`, `capec:hasConsequence`, `capec:scope`, `capec:technicalImpact`, `capec:consequenceLikelihood` (frozen) + `capec:consequence_id`, `capec:consequence_note` (`capec-consequences-v1.0.owl`) | implemented *(v1.2 status update)* | ADR-0001; Impact optional (CAPEC XSD `minOccurs=0`); 10-value CAPEC vocabulary; 814 nodes on `kgcs-v11` |
| Categories, Views, Execution_Flow, Skills, Resources, Indicators, Mitigations, Example_Instances | no | see audit below | planned | `capec-to-owl-v1.0.md` cites terms not declared by any OWL module |

## ATT&CK

Corrected against `attck-ontology-v1.0.owl`, `attck-core-alignment-v1.0.owl`
and `graph-labels-v1.0.owl`. The v1.0 rows that mapped to `rdfs:`/`dct:`
vocabulary or to undeclared `attack:` terms are marked accordingly.

| STIX Field | Required in Source | Target OWL Term(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| `x_mitre_id` | yes | `attack:attackId` | implemented | `T####`, `T####.###`, `TA####` |
| `name` | yes | `attack:name` | implemented | v1.1 (`graph-labels-v1.0.owl`); v1.0 cited `rdfs:label` |
| `kill_chain_phases.phase_name` | no | `attack:phaseName` (Tactic), `attack:contains_by` ≡ `kgcs:belongs_to` (Technique → Tactic) | implemented *(v1.2 status update; v1.1: partial)* | graph `PART_OF`; the Q5 loader resolves the tactic by `attackId` inside the same STIX bundle: 436 edges on `kgcs-v11`, 0 cross-domain (was 1,054 / 618) |
| `x_mitre_is_subtechnique` | no | `attack:isSubtechnique` | implemented (OWL) | graph keeps a separate `SubTechnique` label |
| `relationship_type = subtechnique-of` | no | `attack:subtechnique_of` ⊑ `kgcs:subtechnique_of` | implemented | graph `SUBTECHNIQUE_OF`, exactly one parent |
| `external_references` (CAPEC) | no | `kgcs:implemented_as` | implemented | graph `IMPLEMENTS`, parent techniques only |
| `x_mitre_platforms` | no | `attack:platform` | implemented (OWL) | loader coverage not re-verified |
| `x_mitre_domains` | no | `attack:domain` | implemented | graph `domains` string list on Technique, SubTechnique and Tactic, short form `enterprise` / `mobile` / `ics` (from the bundle file name); required since `attck.shacl.ttl` v1.1; SUBTECHNIQUE_OF domain coherence added |
| `relationship_type = revoked-by`, `x_mitre_deprecated` | no | none (loader behaviour) | implemented *(v1.2 status update)* | Q5 `load_attck.py` / `load_d3fend.py` remap revoked targets and drop deprecated ones (`IMPLEMENTS` 244, `MITIGATED_BY` 3,087 on `kgcs-v11`) |
| `x_mitre_version`, `revoked`, `confidence`, `created_by_ref`, `x_mitre_modified_by_ref`, `x_mitre_tactic_type` | no | `attack:attackVersion`, `attack:revoked`, `attack:confidence`, `attack:createdBy`, `attack:modifiedBy`, `attack:tacticType` | implemented (OWL) | loader coverage not re-verified |
| `kill_chain_phases.kill_chain_name` | no | `attack:killChainName` | implemented (OWL) | `mitre-attack`, `mitre-mobile-attack`, `mitre-ics-attack` |
| `description`, `created`, `modified`, `lang`, `labels` | yes/no | `dct:description`, `dct:created`, `dct:modified`, `dct:language`, `dct:subject` | external | not KGCS terms; unconstrained by shapes |
| `x_mitre_data_sources`, `x_mitre_data_components`, `x_mitre_detection`, `granular_markings`, `extensions` | no | `attack:dataSource`, `attack:dataComponent`, `attack:detection`, `attack:granularMarkings`, `attack:extensions` | planned | cited by v1.0 rows, declared by no OWL module (classes `attack:DataSource` / `attack:DataComponent` exist; the properties do not) |

## ATLAS (`atlas-ontology-v1.1.owl`, v1.2.1, ADR-0004) *(v1.2)*

**Module versions.** `atlas-ontology-v1.0.owl` (spec v1.2.0) is
**deprecated** as of spec v1.2.1 (2026-09-27) and superseded by
`atlas-ontology-v1.1.owl`. v1.0 is sealed by tag `v1.2.0` (Hard Rule 1) and
stays in the repo unmodified; its `atlas:part_of` and `atlas:subtechnique_of`
are marked `owl:deprecated` in v1.1 and are used by no shape, contract or
loader. v1.1 renames the two ATLAS-internal edges to the source's own names,
`atlas:achieves` (graph `ACHIEVES`) and `atlas:specializes` (graph
`SPECIALIZES`), so that no unqualified ATT&CK `PART_OF` / `SUBTECHNIQUE_OF`
count or export can include an ATLAS edge (ADR-0004 open question 1). All
other terms are unchanged.

| Module | Spec release | Status |
| --- | --- | --- |
| `ontology/standards/atlas-ontology-v1.0.owl` | v1.2.0 | deprecated (sealed; superseded by v1.1) |
| `ontology/standards/atlas-ontology-v1.1.owl` | v1.2.1 | current |

MITRE ATLAS as a parallel matrix beside ATT&CK, outside the causal chain;
the only cross-standard edge is `ADAPTED_FROM` (ATLAS → ATT&CK technique).
Source of record: `mitre-atlas/atlas-data` `dist/v6/ATLAS-2026.09.yaml`
(format 6.0.0, release 2026.09, verified 2026-09-27); field-by-field detail
and source profile in `atlas-to-owl-v1.0.md`. Loader: `load_atlas.py`
(session Q18), after `load_attck.py`.

| Source field | Required in Source | Target OWL Term(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| `tactics.<id>` | yes | `atlas:AtlasTactic` | planned (loader) | graph `AtlasTactic`; 16 |
| `techniques.<id>` without `specializes` | yes | `atlas:AtlasTechnique` | planned (loader) | graph `AtlasTechnique`; 120 |
| `techniques.<id>` with `specializes` | yes | `atlas:AtlasSubTechnique` | planned (loader) | graph `AtlasSubTechnique`; 88; not a subclass of `AtlasTechnique` |
| `mitigations.<id>` | yes | `atlas:AtlasMitigation` | planned (loader) | graph `AtlasMitigation`; 40 |
| `id` | yes | `atlas:atlasId` | planned (loader) | `AML.TA####`, `AML.T####`, `AML.T####.###`, `AML.M####`; unique per label |
| `name`, `description` | yes | `atlas:name`, `atlas:description` | planned (loader) | names not unique |
| `created-date`, `modified-date` | yes | `atlas:createdDate`, `atlas:modifiedDate` | planned (loader) | `xsd:date`; graph strings `YYYY-MM-DD` |
| `maturity` | yes (techniques) | `atlas:maturity` | planned (loader) | `Feasible` \| `Demonstrated` \| `Realized`; not in STIX |
| `platforms[]` | yes (techniques) | `atlas:platforms` | planned (loader) | `Enterprise` \| `Predictive AI` \| `Generative AI` \| `Agentic AI` |
| `categories[]`, `lifecycle-phases[]` | yes (mitigations) | `atlas:categories`, `atlas:lifecyclePhases` | planned (loader) | closed vocabularies (3 / 6 values) |
| relationship `sequences.position` | yes | `atlas:matrixPosition` | planned (loader) | on `AtlasTactic`, 1–16; no matrix node |
| relationship `achieves` | yes | `atlas:achieves` *(v1.2.1)* | planned (loader) | graph `ACHIEVES` (ATLAS-only type; never the ATT&CK `PART_OF`); 225 (131 techniques + 94 sub-techniques) |
| relationship `specializes` | yes (sub-techniques) | `atlas:specializes` *(v1.2.1)* | planned (loader) | graph `SPECIALIZES` (ATLAS-only type; never the ATT&CK `SUBTECHNIQUE_OF`); 88; parent id = id prefix |
| relationship `mitigates` | yes | `atlas:mitigates` | planned (loader) | graph `MITIGATES` (mitigation → technique); 361 |
| `attack-reference` on techniques / sub-techniques | no (44 of 208) | `atlas:adapted_from`, `atlas:AdaptedFromStatement`, `atlas:sourceField`, `atlas:attackReferenceId`, `atlas:attackReferenceUrl` | planned (loader) | graph `ADAPTED_FROM {sourceField, attackReferenceId, attackReferenceUrl}` → `Technique` / `SubTechnique`; v1.1 bridge rule (revoked remap, deprecated / unresolved dropped and counted); 43 of 44 resolve on `kgcs-v11` (`T1656` absent) |
| `attack-reference` on tactics / mitigations | no (14 / 4) | none | excluded | see Exclusions |
| `case-studies`, relationship `employs` | — | none | excluded | candidate module (ADR-0004 D5) |

## D3FEND

| Source Field | Required in Source | Target OWL Term(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| technique class IRI fragment | yes | `d3fend:d3fendId` | implemented | `D3-<LETTERS>`; loader fallback to URI fragment (Warning pattern) |
| `rdfs:label` | yes | `d3fend:name` | implemented | v1.1 (`graph-labels-v1.0.owl`) |
| offensive-technique mapping | no | `kgcs:mitigated_by` | implemented | graph `MITIGATED_BY` (Technique → DefensiveTechnique); the only edge `load_d3fend.py` writes; v1.1 revoked/deprecated rule applied (3,087 on `kgcs-v11`) |
| `d3fend:references_cwe`, `d3fend:counters_attack_pattern` (frozen OWL) | no | as declared | planned | declared in `d3fend-ontology-v1.0.owl`, never loaded; policy call pending (shapes/README.md, D3FEND v1.1 candidates) — the same call governs KEV `cwes` (ADR-0003 Open question 2) |
| DefensiveTactic, Procedure, Capability, PrerequisiteCondition | no | `d3fend:DefensiveTactic`, `d3fend:Procedure`, `d3fend:Capability`, `d3fend:PrerequisiteCondition` | implemented (OWL) | loader coverage not re-verified |

## CAR

| Source Field | Required in Source | Target OWL Term(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| `id` | yes | `car:analyticId` | implemented | `CAR-YYYY-MM-NNN` |
| `title` | yes | `car:title` | implemented | v1.1 (`graph-labels-v1.0.owl`); v1.0 cited `rdfs:label` |
| `coverage[].technique` | yes | `kgcs:detected_by` | implemented | graph `DETECTED_BY` (Technique → DetectionAnalytic) |
| `coverage[].subtechniques[]` | no | `kgcs:detected_by` | implemented *(v1.3 row)* | graph `DETECTED_BY` (SubTechnique → DetectionAnalytic), on the sub-technique itself, no roll-up (`car-to-owl-v1.0.md`, "v1.3") |
| `submission_date`, `information_domain`, `platforms`, `subtypes`, `analytic_types`, `contributors` | varies | `car:submissionDate`, `car:informationDomain`, `car:applicablePlatforms`, `car:analyticSubtypes`, `car:analyticTypes`, `car:contributors` | implemented (OWL) | loader coverage not re-verified |
| data models, sensors, implementations | no | see audit below | planned | `car-to-owl-v1.0.md` cites `kgcs:CyberObservable`, `kgcs:DataSource`, `car:hasImplementation` … undeclared |

## SHIELD

| Source Field | Required in Source | Target OWL Term(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| technique `id` | yes | `shield:techniqueId` | implemented | `DTE####`; graph label `DeceptionTechnique` (OWL `shield:DefensiveTechnique ⊑ kgcs:DefensiveTechnique` is the recorded deviation) |
| technique `name` | yes | `shield:name` | implemented | v1.1 (`graph-labels-v1.0.owl`); v1.0 cited `rdfs:label` |
| ATT&CK mapping | no | `kgcs:countered_by` | implemented | graph `COUNTERED_BY` (Technique → DeceptionTechnique) |
| tactics, opportunities, use cases, procedures | no | `shield:tacticId`, `shield:opportunityId`, `shield:useCaseId`, `shield:procedureId` + classes | implemented (OWL) | loader coverage not re-verified |
| ATT&CK mapping record fields | no | `shield:mapToAttack`, `shield:attackTechniqueId`, `shield:attackTacticId` | planned | cited by `shield-to-owl-v1.0.md`, undeclared |

## ENGAGE

| Source Field | Required in Source | Target OWL Term(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| activity / approach / goal `id` | yes | `engage:activityId`, `engage:approachId`, `engage:goalId` | implemented | `[ES]AC####`, `[ES]AP####`, `[ES]GO####` (patterns derived from loader source, not re-verified against raw data) |
| `name` | yes | `engage:name` | implemented | v1.1 (`graph-labels-v1.0.owl`); v1.0 cited `rdfs:label` |
| `attack_techniques[]` | no | `kgcs:disrupts` | implemented | graph `DISRUPTS` (EngagementConcept → Technique) |
| `goals[]`, references, EAVs | no | `engage:supports_goal`, `engage:Reference`, `engage:refId`, … | implemented (OWL) | loader coverage not re-verified; `engage:approach_enables` is cited but undeclared |

## Bridge edge provenance (`derivation-provenance-v1.0.owl`, v1.3, ADR-0009) *(v1.3)*

The five edges between ATT&CK and the standards around it carry three
index-aligned lists, one entry per declaration behind the edge. RDF form: one
`derivation:BridgeStatement` per edge (`shapes/derivation.shacl.ttl`). No new
edge and no new hop. The rules each source applies are in the "v1.3" section of
its mapping document.

| Source Field | Required in Source | Target OWL Term(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| derived: the rule that turns a declaration into the edge | derived | `derivation:ruleIds` | planned (loader) | edge property `ruleIds`, 6-value vocabulary |
| the ATT&CK id as the source cites it | yes | `derivation:citedIds` | planned (loader) | edge property `citedIds` |
| the source that declares the relation | derived | `derivation:declaringSources` | planned (loader) | edge property `declaredBy`: `CAPEC` / `ATTCK` / `D3FEND` / `CAR` / `SHIELD` / `ENGAGE` |

| Edge | Declared by | Cited id comes from | Revoked targets remapped |
| --- | --- | --- | --- |
| `IMPLEMENTS` | CAPEC, ATT&CK | `Taxonomy_Mappings` `Entry_ID`; the `x_mitre_id` of the object with a `capec` reference | since v1.1 |
| `MITIGATED_BY` | D3FEND | `off_tech_id` | since v1.1 |
| `DETECTED_BY` | CAR | `coverage[].technique`, `coverage[].subtechniques[]` | planned (loader) |
| `COUNTERED_BY` | SHIELD | the technique id of the mapping record | planned (loader) |
| `DISRUPTS` | ENGAGE | `attack_techniques[].id`; the reference loader reads `attack_id` from `attack_mapping.json` | planned (loader) |

## Load counters (`build-metadata-v1.1.owl`, v1.3) *(v1.3)*

`BuildMetadata.loadCounters` (`build:load_counter`) is an optional string list
of `<STEP>.<counter>=<n>` values: what each load step dropped, skipped or
collapsed. `build.shacl.ttl` v1.3 checks the form and allows one value per
`<STEP>.<counter>` key; it does not check the names. The table is the
vocabulary of v1.3. All counters are **planned (loader)**.

The NVD-derived counters (`CVSS.*`, `SSVC.*`, `CWE.*`) use, for a CVE with
several records, the same record as `vulnStatus` and `description`: the one
with the greatest `lastModified` (`cve-enrichment-to-owl-v1.0.md`,
"Transformation Notes"). It is what "the newest record" means below.

In the counters of the bridge edges, as in the "v1.3" section of
`attck-to-owl-v1.0.md`, every dropped edge is one or the other, never both:

- **deprecated**: the cited id, or the end of its `revoked-by` chain, is
  deprecated;
- **unresolved**: every other dropped edge: the cited id is in none of the
  loaded bundles, or it is revoked with no live successor, or (`IMPLEMENTS`
  only) the parent of the roll-up is not a live technique.

| Counter | Counts |
| --- | --- |
| `KEV.dropped_no_vulnerability` | KEV catalog entries whose CVE has no `Vulnerability` node |
| `EPSS.dropped_no_vulnerability` | EPSS rows whose CVE has no `Vulnerability` node |
| `SSVC.dropped_non_adp` | `ssvcV203` entries whose source is not a declared ADP |
| `SSVC.duplicates_collapsed` | ADP entries that repeat an `ssvcId` already read |
| `SSVC.dropped_no_vulnerability` | decisions whose CVE has no `Vulnerability` node |
| `CVSS.entries_not_selected` | metric entries not loaded because another entry of the same CVE and CVSS version was selected |
| `CWE.caused_by_placeholder` | distinct (CVE, value) pairs, in the newest record of each CVE, whose value is `NVD-CWE-Other` or `NVD-CWE-noinfo` |
| `CWE.caused_by_not_a_weakness` | distinct (CVE, CWE id) pairs, in the newest record of each CVE, whose id is not a Weakness of the loaded catalog (a Category, Grouping or View) |
| `ATTCK.skipped_revoked` | ATT&CK objects not loaded because they are revoked or deprecated |
| `ATTCK.implements_dropped_deprecated` | references behind `IMPLEMENTS` dropped as deprecated |
| `ATTCK.implements_unresolved` | references behind `IMPLEMENTS` whose reference is unresolved |
| `D3FEND.mitigated_by_dropped_deprecated` | D3FEND (ATT&CK id, technique) pairs dropped as deprecated |
| `D3FEND.mitigated_by_unresolved` | D3FEND (ATT&CK id, technique) pairs whose ATT&CK id is unresolved |
| `CAR.detected_by_dropped` | CAR citations that give no `DETECTED_BY` edge (deprecated or unresolved id) |
| `SHIELD.countered_by_dropped` | SHIELD mapping records that give no `COUNTERED_BY` edge (deprecated or unresolved id) |
| `ENGAGE.disrupts_dropped` | ENGAGE citations that give no `DISRUPTS` edge (deprecated or unresolved id) |

## Build metadata (`build-metadata-v1.1.owl`, v1.3; `build.shacl.ttl` v1.3)

Implemented by the Q6 postscript: one `BuildMetadata` node on `kgcs-v11`
with 10 `sourceSnapshots` and `pipelineCommit` (2026-09-27) *(v1.2 status
update)*.

| Source | Required | Target OWL Term(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| pipeline `SPEC_VERSION` | yes | `build:spec_version` | implemented | |
| load completion instant | yes | `build:build_timestamp` | implemented | |
| `git rev-parse HEAD` of kgcs-pipeline | yes | `build:pipeline_commit` | implemented | |
| per-source download snapshot | yes | `build:source_snapshot` | implemented | `<SOURCE>=<snapshot>`, at most one value per SOURCE (`build.shacl.ttl` v1.1) |
| KEV catalog version | yes (v1.2) | `build:source_snapshot` | planned (loader) *(v1.2)* | `KEV=<catalogVersion>`, e.g. `KEV=2026.09.25` |
| EPSS score date + model | yes (v1.2) | `build:source_snapshot` | planned (loader) *(v1.2)* | `EPSS=<scoreDate>;model:<modelVersion>`, e.g. `EPSS=2026-09-27;model:v2026.06.15`; SSVC has no key (covered by `CVE=`) |
| ATLAS release | yes (v1.2) | `build:source_snapshot` | planned (loader) *(v1.2)* | `ATLAS=<collection.version>`, e.g. `ATLAS=2026.09` (ADR-0004 D6) |
| per-step load counts | no | `build:load_counter` | planned (loader) *(v1.3)* | `<STEP>.<counter>=<n>`; graph `loadCounters`; vocabulary in "Load counters" |

Snapshot value per source: the exact release loaded, taken from the source
itself wherever the source states it. Otherwise it is the download instant
recorded by the downloader.

| SOURCE | Snapshot value | Example |
| --- | --- | --- |
| `CWE` | catalogue `Version` attribute | `CWE=4.20` |
| `CAPEC` | catalogue `Version` attribute | `CAPEC=3.9` |
| `D3FEND` | ontology `owl:versionInfo` | `D3FEND=1.3.0` |
| `ATTCK` | One key for the three bundles. If all three carry an `x-mitre-collection` with the same `x_mitre_version`: that release. Otherwise `download:<date>;modified-max:<max modified across the three bundles>`. Never the `x-mitre-matrix` `x_mitre_version` (object version, not the ATT&CK release). Per-domain keys remain a candidate | `ATTCK=18.1`; today `ATTCK=download:2026-09-06;modified-max:2026-08-04` |
| `CVE`, `CPE`, `CVSS` | NVD feed / API download instant (UTC) | `CVE=2026-09-01T03:00:00Z` |
| `CAR`, `SHIELD`, `ENGAGE` | release tag if any, else repository commit or download date | `ENGAGE=1.0` |
| `KEV` *(v1.2)* | file `catalogVersion` | `KEV=2026.09.25` |
| `EPSS` *(v1.2)* | header `score_date` (date part) and `model_version` | `EPSS=2026-09-27;model:v2026.06.15` |
| `ATLAS` *(v1.2)* | `collection.version` of the versioned YAML loaded (never the `ATLAS-latest.yaml` symlink) | `ATLAS=2026.09` |

The comment on `build:source_snapshot` in the sealed `build-metadata-v1.0.owl`
enumerates the ten v1.0 sources; `build-metadata-v1.1.owl` names all thirteen
*(v1.3)*. The `sh:pattern` in `build.shacl.ttl` is the normative vocabulary.

## Exclusions (v1.3) — deliberately not mapped

Everything in this table was considered for the decision layer, the ATLAS
module or v1.3 and left out on purpose. A row leaves this table only through an ADR.

| Item | Why excluded | Where it may come back |
| --- | --- | --- |
| VEX (OpenVEX / CSAF VEX), CSAF advisories | Vendor exploitability statements and advisories: a second decision layer with its own actors; not in the v1.2 perimeter (`kgcs-research` D-Q7) | Paper expectation 2.0; needs its own ADR |
| purl / SBOM (CycloneDX, SPDX) | The seam between inventory and CPE; an asset-side concern, not a decision input | Experiment E6 (after the seam spec) |
| OCSF, Sigma | Telemetry and detection formats; neither a standard of the chain nor a decision input | Paper expectation 2.0 |
| KEV `cwes[]` as `CAUSED_BY` edges | Would let a decision source write the chain and change the `CAUSED_BY` count (ADR-0003 A4) | ADR-0003 Open question 2, with the D3FEND `references_cwe` policy call |
| KEV file `title`, `count` | File metadata; `count` is a loader check | — |
| KEV CSV twin (`known_exploited_vulnerabilities.csv`) | Same content as the JSON | — |
| EPSS API (`api.first.org/data/v1/epss`) | Same values at 9 decimals; the CSV is the source of record with the model header | Loader check only |
| EPSS files before 2022-02-04 (EPSS v1) | No header line, so no `model_version` / `score_date`; not loadable by this mapping | — |
| EPSS daily history back-fill | A load parameter (how many files), not a mapping change | ADR-0003 Open question 3 (Q18/Q20) |
| SSVC entries by non-ADP sources | CISA-as-CNA (`9119a7d8-…`) is timestamped but is a CNA; CNA-role entries have no timestamp and no id, so no key | ADR-0003 Open question 1 |
| SSVC optional fields `computed`, `decisionTree`, `decisionTreeUrl`, `generator`, `$schema` | Absent from every NVD entry verified (85,454 entries) | If NVD starts publishing them |
| SSVC decision-tree outcome (Track / Track\* / Attend / Act) | Not published by NVD; deriving it would be inference in KGCS | Never in Core; a consumer may compute it from the three stored points |
| Any derived exploitability / priority score | Would introduce probabilistic or decision semantics into Core | Never (ADR-0003 D2) |
| ATLAS case studies (`AML.CS####`, 73) and `employs` (665, with `tactic` / `step-id` / `leads-to`) | Incidents and exercises, the ATLAS analogue of ATT&CK Groups/Campaigns (not loaded either); not in the card's v1.0 scope | Candidate `AtlasCaseStudy` module, own ADR (ADR-0004 D5, Open question 4) |
| ATLAS `attack-reference` on tactics (14) | The v1.0 bridge is technique-only; all 14 targets are enterprise tactics | ADR-0004 Open question 3 |
| ATLAS `attack-reference` on mitigations (4: `M1044`, `M1041`, `M1045`, `M1017`) | KGCS has no ATT&CK mitigation (`course-of-action`) class: no target | Only if ATT&CK mitigations enter KGCS |
| ATLAS `references[]`, `uuid`, `mitigates[].description`, `collection` / `matrix` objects | Bibliography, surrogate ids and per-edge prose; `collection.version` goes to `BuildMetadata` | — |
| Any CAPEC → ATLAS or ATLAS → D3FEND / CAR / SHIELD / ENGAGE / CWE edge | Declared by no source; would make ATLAS a hop of the chain (Hard Rule 2) | Never without a source that declares it and an ADR |
| `stix-atlas.json` as source of record; the `atlas-navigator-data` copy | STIX lacks `maturity`; the navigator copy is stale (collection 0.1) | STIX release asset stays a cross-check |
| CWE `Groupings` *(v1.3)* (the CWE 5.0 catalog has them where 4.20 had `Categories`) | Not Weaknesses: KGCS loads neither as a node, `CAUSED_BY` cannot target one, and passing it on to the member weaknesses would be inference. The pairs dropped for this are counted in `CWE.caused_by_not_a_weakness` | A new class with its own ADR |
| CWE `Dimensions` *(v1.3)* (per-weakness element of the CWE 5.0 catalog) | No KGCS term and no query that needs it | A versioned CWE module with its own ADR |
| CVE `descriptions[]` in `es`, or any language other than `en` *(v1.3)* | `cve:description` carries the English text only, literally | A versioned CVE module |

## Audit — terms cited by mapping docs but declared by no OWL module

Scripted 2026-09-27 over every `` `prefix:term` `` in the new v1.2 docs
(`kev-to-owl-v1.0.md` 19 terms, `epss-to-owl-v1.0.md` 13, `ssvc-to-owl-v1.0.md`
15, `docs/adr/ADR-0003-decision-extension.md` 13,
`contracts/agent-consumable-schema.md` 10) against the union of
`ontology/**/*.owl` (19 modules after v1.2): **0 undeclared**. The ATLAS
docs (`atlas-to-owl-v1.0.md` 22 terms, ADR-0004 18 OWL terms) were audited
the same way on 2026-09-27 against all 22 `.owl` files present after the
ATLAS module: **0 undeclared**. The v1.1 rows
below are unchanged (design intent in the v1.0 mapping docs that never
reached an OWL module; each is "planned" until a versioned module declares
it).

| Mapping doc | Cited | Undeclared |
| --- | --- | --- |
| `attck-to-owl-v1.0.md` | 36 | `attack:Identity`, `attack:dataComponent`, `attack:dataSource`, `attack:detection`, `attack:extensions`, `attack:granularMarkings` |
| `capec-to-owl-v1.0.md` | 45 | `capec:categoryConcerns`, `capec:categoryReferences`, `capec:consequences`, `capec:executionSteps`, `capec:hasMember`, `capec:memberOf`, `capec:references`, `capec:relatedPatterns`, `capec:skillsRequired`, `capec:viewAudience`, `capec:viewMembers` |
| `car-to-owl-v1.0.md` | 31 | `car:hasImplementation`, `car:model_collected_by`, `car:references_datamodel`, `kgcs:CyberObservable`, `kgcs:DataSource` |
| `d3fend-to-owl-v1.0.md` | 22 | `d3fend:AppliedWhitelisting`, `d3fend:DefensiveTechnique`, `d3fend:OffensiveTactic`, `d3fend:OffensiveTechnique` |
| `engage-to-owl-v1.0.md` | 19 | `engage:approach_enables` |
| `shield-to-owl-v1.0.md` | 17 | `shield:attackTacticId`, `shield:attackTechniqueId`, `shield:mapToAttack` |
| `mapping-coverage-matrix-v1.0.md` | 48 | `attack:dataComponent`, `attack:dataSource`, `attack:detection`, `attack:extensions`, `attack:granularMarkings` |
| `kev-to-owl-v1.0.md`, `epss-to-owl-v1.0.md`, `ssvc-to-owl-v1.0.md` *(v1.2)* | 19 / 13 / 15 | none |
| `atlas-to-owl-v1.0.md`, `docs/adr/ADR-0004-atlas-module.md` *(v1.2)* | 22 / 18 (ADR also names 6 SHACL shapes, not OWL terms) | none |
| all other mapping docs | — | none |

*(v1.3)* Audited the same way on 2026-12-26 against the 26 `.owl` files:
`cve-enrichment-to-owl-v1.0.md`, the "v1.3" sections of the bridge mapping
docs, ADR-0009 and `contracts/agent-consumable-schema.md`: **0 undeclared OWL
terms** (the SHACL shape names they cite are not OWL terms).

## ETL Test Priorities

1. Validate deterministic IDs (`matchCriteriaId`, `cveId`, `cweId`, `scoreId`, `vcId`, `vcnId`, `consequenceId`, and *(v1.2)* `epssId`, `ssvcId`, `KevEntry.cveId`).
2. Validate CPEMatch expansion (`cpe:matchesPlatform`) against `matches[]` arrays.
3. Validate CVE configuration boolean handling (`operator`, `negate`, `vulnerable`) before `cve:affects` edge emission — expressible as `shapes/cve.shacl.ttl` v1.1 on an RDF export.
4. Validate CVSS multi-version coexistence (do not overwrite prior score nodes).
5. Re-run `shapes/cwe.shacl.ttl` v1.2 and `shapes/capec.shacl.ttl` v1.1 against exported data after each CWE/CAPEC reload; the enrichment `sh:minCount 1` constraints must pass.
6. Exactly one `BuildMetadata` node per graph (Cypher), `shapes/build.shacl.ttl` v1.2 on export.
7. Zero `PART_OF` edges crossing domains (Cypher in `attck-to-owl-v1.0.md`, v1.1); 436 on the 2026-09-06 bundles.
8. `CAUSED_BY` count unchanged on the same raw data (331,107), and `size(sources) = size(sourceRoles) = size(types)` on every edge.
9. Per-bridge counts (remapped / dropped deprecated / unresolved) reported by the loader and recorded with the snapshot.
10. *(v1.2)* After `load_kev.py` / `load_epss.py` / `load_ssvc.py`: every decision node has exactly one incoming edge and it is the has_\* edge from the Vulnerability with the same `cveId`; no edge leaves a decision node (`shapes/decision.shacl.ttl` on export, or the Cypher equivalents in the three mapping docs); `count(EpssScore)` never decreases; dropped-and-counted totals per source recorded with the snapshot.
11. *(v1.2)* After `load_atlas.py`: node and edge counts equal the source profile of the pinned release (2026.09: 16 / 120 / 88 / 40 nodes, 225 `ACHIEVES`, 88 `SPECIALIZES`, 361 `MITIGATES`, `ADAPTED_FROM` = 44 − unresolved); zero edges between an ATLAS node and a non-ATLAS node other than outgoing `ADAPTED_FROM`; every `ADAPTED_FROM` carries `sourceField` / `attackReferenceId` / `attackReferenceUrl`; no `Atlas*` node carries a `PART_OF` or `SUBTECHNIQUE_OF`, and the ATT&CK `PART_OF` and `SUBTECHNIQUE_OF` counts, qualified or not, are unchanged (v1.2.1). Cypher in `atlas-to-owl-v1.0.md`.
11. *(v1.2)* **Chain equivalence:** every chain export (nodes and edges of `CPE → CVE/CVSS → CWE → CAPEC → ATT&CK → defences`, `CAUSED_BY` with provenance, `BuildMetadata` minus the two new keys) is hash-identical between `kgcs-v11` and `kgcs-v12` on the same raw data (session Q19 gate). The decision extension adds nodes and edges; it must change nothing else.
12. *(v1.3)* Every `Vulnerability` has `vulnStatus` and `description`; every edge of the five bridges has `ruleIds`, `citedIds` and `declaredBy` of equal length (a post-load check: there is no SHACL coverage shape); the `loadCounters` of the build equal the values expected from the raw data.
