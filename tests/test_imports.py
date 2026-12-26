"""Every ``owl:imports`` in ``ontology/`` resolves through ``ontology/catalog-v001.xml``.

The modules import namespace IRIs (for example ``.../core#``) while they
declare different ontology IRIs (for example ``.../core#CoreOntology``). OWL
tools (OWL API, Protege, ROBOT) resolve an import by ontology IRI or by
dereferencing it on the web, so without the catalog none of the nine import
targets loads. The frozen ``*-vX.Y.owl`` files are not edited; the catalog is
the additive fix, and this module keeps it complete and correct:

* the catalog is a well-formed OASIS XML catalog with at least one entry;
* every import target used in ``ontology/`` has exactly one entry, and every
  entry is used by at least one import;
* every entry points to an existing ``.owl`` file under ``ontology/`` whose
  single ``owl:Ontology`` header lies in the imported namespace;
* for every module, the transitive import closure resolves to local files
  only, and loading it adds triples.

This is a static check with rdflib; it does not run an OWL reasoner or a
profile validator. ``robot merge --catalog ontology/catalog-v001.xml`` is the
tool-level check (see CHANGELOG).
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from rdflib import OWL, RDF, URIRef

from conftest import ONTOLOGY_DIR, ROOT, owl_files, parse_turtle

CATALOG = ONTOLOGY_DIR / "catalog-v001.xml"
CATALOG_NS = "{urn:oasis:names:tc:entity:xmlns:xml:catalog}"


def _catalog() -> dict[str, Path]:
    if not CATALOG.exists():
        pytest.fail(f"{CATALOG.relative_to(ROOT)} is missing")
    root = ET.parse(CATALOG).getroot()
    if root.tag != f"{CATALOG_NS}catalog":
        pytest.fail(f"{CATALOG.relative_to(ROOT)}: root element is {root.tag}, not an OASIS catalog")
    entries: dict[str, Path] = {}
    for el in root.iter(f"{CATALOG_NS}uri"):
        name, target = el.get("name"), el.get("uri")
        if not name or not target:
            pytest.fail(f"{CATALOG.relative_to(ROOT)}: <uri> entry without name or uri")
        if name in entries:
            pytest.fail(f"{CATALOG.relative_to(ROOT)}: duplicate entry for {name}")
        entries[name] = (CATALOG.parent / target).resolve()
    if not entries:
        pytest.fail(f"{CATALOG.relative_to(ROOT)}: zero <uri> entries")
    return entries


def _imports(path: Path) -> set[str]:
    return {str(o) for o in parse_turtle(path).objects(None, OWL.imports)}


def _all_imports() -> set[str]:
    targets: set[str] = set()
    for path in owl_files():
        targets |= _imports(path)
    if not targets:
        pytest.fail("No owl:imports found under ontology/: nothing to check")
    return targets


def test_catalog_covers_every_import_exactly():
    entries = _catalog()
    targets = _all_imports()
    missing = sorted(targets - set(entries))
    unused = sorted(set(entries) - targets)
    assert not missing, f"owl:imports without a catalog entry: {missing}"
    assert not unused, f"catalog entries no module imports: {unused}"


@pytest.mark.parametrize("name", sorted(_catalog()), ids=lambda n: n.rsplit("/", 1)[-1])
def test_catalog_entry_points_to_declaring_module(name):
    target = _catalog()[name]
    assert target.is_file(), f"{name} -> {target} does not exist"
    assert ONTOLOGY_DIR.resolve() in target.parents, f"{name} -> {target} is outside ontology/"
    headers = list(parse_turtle(target).subjects(RDF.type, OWL.Ontology))
    assert len(headers) == 1, f"{target.name}: expected exactly one owl:Ontology header"
    assert str(headers[0]).startswith(name), (
        f"{name} -> {target.name}, whose ontology IRI {headers[0]} is not in that namespace"
    )


@pytest.mark.parametrize("path", owl_files(), ids=lambda p: p.name)
def test_import_closure_resolves_locally(path):
    entries = _catalog()
    seen: set[Path] = set()
    todo = [path.resolve()]
    while todo:
        current = todo.pop()
        if current in seen:
            continue
        seen.add(current)
        for target in _imports(current):
            assert target in entries, f"{current.name}: import {target} has no catalog entry"
            todo.append(entries[target])
    own = len(parse_turtle(path))
    closure = sum(len(parse_turtle(p)) for p in seen)
    if _imports(path):
        assert len(seen) > 1 and closure > own, f"{path.name}: import closure added nothing"
