#!/usr/bin/env python3
# Feature: WS-ONT-1
"""Deterministic offline validator for the Tier-2 Platform Ontology and four-tier contract."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any

from pyshacl import validate as shacl_validate
from rdflib import Graph, Namespace, RDF, RDFS, URIRef

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "tools" / "check-rules") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools" / "check-rules"))

from check_rules import build_w7_forbidden_regex, load_w7_forbidden_names  # noqa: E402

K_NS = "https://nexus.example.org/kernel#"
FLEET_NS = "https://fabrik.example.org/ontologie/fleet#"
EX_NS = "https://fabrik.example.org/ontologie/referenz#"
OWL_NS = "http://www.w3.org/2002/07/owl#"
SH = Namespace("http://www.w3.org/ns/shacl#")
SKOS = Namespace("http://www.w3.org/2004/02/skos/core#")
FLEET = Namespace(FLEET_NS)

ALLOWED_TIER2_SUBJECT_PREFIXES: tuple[str, ...] = (
    FLEET_NS,
    "https://fabrik.example.org/ontologie/plattform",
)

REQUIRED_TIER3_MARKS: tuple[str, ...] = (
    "einstufung",
    "personenbezogen",
    "zeilenregel",
    "feld",
)

REQUIRED_PLATFORM_ACTIONS: tuple[str, ...] = (
    "StartCapability",
    "AnswerHold",
    "CapabilityNutzen",
    "CreateCapabilityRecord",
    "UpdateCapabilityRecord",
)

FORBIDDEN_TIER2_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"Cell|CellPlacement|ProjectSpace|project-space|Projektraum|"
    r"RunState|run-state|LaufStatus|AusfuehrungStatus|"
    r"istArt|clusterweit"
    r")(?![A-Za-z0-9])",
    re.IGNORECASE,
)

# Synthetic Tier-3 Enterprise A (`ex:`) fixture proving IRI compatibility with nexus-enterprise.
SYNTHETIC_TIER3_ENTERPRISE_A = """\
@prefix ex: <https://fabrik.example.org/ontologie/referenz#> .
@prefix fleet: <https://fabrik.example.org/ontologie/fleet#> .
@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

ex:Agreement a owl:Class ;
    rdfs:label "Synthetic Agreement"@en ;
    fleet:einstufung fleet:Einstufung-normal ;
    fleet:zeilenregel fleet:Zeilenregel-lesen-F, fleet:Zeilenregel-schreiben-W .

ex:EmployeeRecord a owl:Class ;
    rdfs:label "Synthetic Employee Record"@en ;
    fleet:einstufung fleet:Einstufung-vertraulich ;
    fleet:personenbezogen true ;
    fleet:zeilenregel fleet:Zeilenregel-lesen-S, fleet:Zeilenregel-schreiben-W .

ex:agreementCode a owl:DatatypeProperty ;
    rdfs:domain ex:Agreement ;
    rdfs:range xsd:string ;
    fleet:feld "agreementCode" .

ex:AgreementShape a sh:NodeShape ;
    sh:targetClass ex:Agreement ;
    sh:closed true ;
    sh:ignoredProperties ( rdf:type ) ;
    sh:property [
        sh:path ex:agreementCode ;
        sh:minCount 1 ;
        sh:maxCount 1 ;
        sh:datatype xsd:string ;
        sh:minLength 1 ;
        sh:maxLength 64 ;
    ] .

ex:agreement-001 a ex:Agreement ;
    ex:agreementCode "agr-001" .
"""

# Synthetic Tier-3 Enterprise B (disjoint namespace) proving multi-enterprise reuse (§5.3)
# without changing Tier 1 (`k:`) or Tier 2 (`fleet:`).
SYNTHETIC_TIER3_ENTERPRISE_B = """\
@prefix alt: <https://second-enterprise.example.org/ontology/core#> .
@prefix fleet: <https://fabrik.example.org/ontologie/fleet#> .
@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

alt:WorkOrder a owl:Class ;
    rdfs:label "Synthetic Work Order"@en ;
    fleet:einstufung fleet:Einstufung-normal ;
    fleet:zeilenregel fleet:Zeilenregel-lesen-L, fleet:Zeilenregel-schreiben-W .

alt:orderRef a owl:DatatypeProperty ;
    rdfs:domain alt:WorkOrder ;
    rdfs:range xsd:string ;
    fleet:feld "orderRef" .

alt:WorkOrderShape a sh:NodeShape ;
    sh:targetClass alt:WorkOrder ;
    sh:closed true ;
    sh:ignoredProperties ( rdf:type ) ;
    sh:property [
        sh:path alt:orderRef ;
        sh:minCount 1 ;
        sh:maxCount 1 ;
        sh:datatype xsd:string ;
        sh:minLength 1 ;
        sh:maxLength 32 ;
    ] .

alt:order-001 a alt:WorkOrder ;
    alt:orderRef "wo-001" .
"""

# Concrete Tier-4 synthetic instances exercising every Tier-2 SHACL shape.
SYNTHETIC_TIER4_INSTANCES = """\
@prefix fleet: <https://fabrik.example.org/ontologie/fleet#> .
@prefix inst: <https://installation.example.org/tier4#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

inst:factory-alpha a fleet:Factory ;
    fleet:factoryName "alpha" .

inst:class-normal a fleet:DataClass ;
    fleet:dataClassName "normal" ;
    fleet:dataClassOrder 1 .

inst:stream-core a fleet:Stream ;
    fleet:streamName "core" ;
    fleet:streamLifecycle fleet:StreamLifecycle-active ;
    fleet:streamAccess fleet:StreamAccess-gitops ;
    fleet:streamPool fleet:StreamPool-shared ;
    fleet:streamRuntime fleet:StreamRuntime-default ;
    fleet:streamUsesKernel true ;
    fleet:streamDataClass inst:class-normal ;
    fleet:belongsToFactory inst:factory-alpha .

inst:task-standing a fleet:Task ;
    fleet:taskId "betrieb/core" ;
    fleet:belongsToStream inst:stream-core .

inst:adapter-ledger a fleet:BindingAdapter ;
    fleet:adapterName "ledger" ;
    fleet:adapterLifecycle fleet:BindingAdapterLifecycle-active ;
    fleet:adapterKind fleet:BindingAdapterKind-schema-pg ;
    fleet:adapterPort 8443 .

inst:rec-ref-1 a fleet:DatensatzVerweis ;
    fleet:recordName "rec-001" ;
    fleet:recordRevision "rev-1" ;
    fleet:recordDigest "sha256:0000000000000000000000000000000000000000000000000000000000000001" .
"""


@dataclass(frozen=True)
class OntologyFinding:
    code: str
    path: str
    message: str

    def format(self) -> str:
        return f"{self.code} {self.path}: {self.message}"


def _run_shacl(shapes: Graph, data: Graph, *, data_half: bool) -> list[str]:
    conforms, results, _ = shacl_validate(
        data,
        shacl_graph=shapes,
        inference="none",
        advanced=False,
        js=False,
        do_owl_imports=False,
        allow_infos=False,
        allow_warnings=False,
    )
    messages = sorted(
        (f"{results.value(r, SH.focusNode)}: " if data_half else "")
        + str(results.value(r, SH.resultMessage))
        for r in results.subjects(RDF.type, SH.ValidationResult)
    )
    if not conforms and not messages:
        messages.append("SHACL validation failed without a result message")
    return messages


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _scheme_notations(graph: Graph, scheme_iri: URIRef) -> set[str]:
    notations: set[str] = set()
    for concept in graph.subjects(SKOS.inScheme, scheme_iri):
        for literal in graph.objects(concept, SKOS.notation):
            notations.add(str(literal))
    return notations


def _parse_turtle_file(path: Path, rel: str, findings: list[OntologyFinding]) -> Graph | None:
    if path.is_symlink() or not path.is_file():
        findings.append(OntologyFinding("ONT_FILE_INVALID", rel, "must be a regular file, not a symlink"))
        return None
    graph = Graph()
    try:
        graph.parse(path, format="turtle")
    except Exception as exc:  # noqa: BLE001
        findings.append(OntologyFinding("ONT_TURTLE_SYNTAX", rel, f"RDF 1.1 Turtle parse failed: {exc}"))
        return None
    return graph


def check_tier1_pin(root: Path) -> tuple[Graph | None, list[OntologyFinding]]:
    findings: list[OntologyFinding] = []
    pin_path = root / "fixtures" / "kernel-contract" / "kernel-pin.json"
    if not pin_path.is_file():
        findings.append(OntologyFinding("ONT_TIER1_PIN_MISSING", "fixtures/kernel-contract/kernel-pin.json", "missing kernel pin file"))
        return None, findings
    pin = _load_json(pin_path)
    vocab = pin.get("vocabulary")
    if not isinstance(vocab, dict):
        findings.append(OntologyFinding("ONT_TIER1_PIN_MISSING", "fixtures/kernel-contract/kernel-pin.json", "missing `vocabulary` pin entry"))
        return None, findings
    vendored_rel = vocab.get("vendored_path")
    expected_sha = vocab.get("sha256")
    if not isinstance(vendored_rel, str) or not isinstance(expected_sha, str):
        findings.append(OntologyFinding("ONT_TIER1_PIN_MISSING", "fixtures/kernel-contract/kernel-pin.json", "incomplete `vocabulary` pin entry"))
        return None, findings
    vendored_path = root / vendored_rel
    if not vendored_path.is_file() or vendored_path.is_symlink():
        findings.append(OntologyFinding("ONT_TIER1_PIN_MISSING", vendored_rel, "missing vendored Tier-1 kernel.ttl"))
        return None, findings
    actual_sha = hashlib.sha256(vendored_path.read_bytes()).hexdigest()
    if actual_sha != expected_sha:
        findings.append(
            OntologyFinding(
                "ONT_TIER1_SHA_MISMATCH",
                vendored_rel,
                f"SHA-256 mismatch: expected {expected_sha}, got {actual_sha}",
            )
        )
        return None, findings
    graph = _parse_turtle_file(vendored_path, vendored_rel, findings)
    return graph, findings


def check_tier2_boundaries(
    root: Path,
    tier2_files: list[tuple[str, Path, Graph]],
) -> list[OntologyFinding]:
    findings: list[OntologyFinding] = []
    w7_names, w7_meta_findings = load_w7_forbidden_names(root)
    for mf in w7_meta_findings:
        findings.append(OntologyFinding("ONT_W7_METADATA", mf.path, mf.message))
    w7_re = build_w7_forbidden_regex(w7_names)

    for rel, path, graph in tier2_files:
        # 1. Inspect every RDF triple for Tier-1 (`k:`), Tier-3 (`ex:` or foreign), and forbidden concepts.
        for s, p, o in graph:
            for term in (s, p, o):
                if isinstance(term, URIRef):
                    iri = str(term)
                    if iri.startswith(K_NS):
                        findings.append(
                            OntologyFinding(
                                "ONT_TIER1_REDECLARATION",
                                rel,
                                f"Tier-2 file must not declare or redefine Tier-1 kernel term `{iri}`",
                            )
                        )
                    elif iri.startswith(EX_NS):
                        findings.append(
                            OntologyFinding(
                                "ONT_TIER3_DOMAIN_TERM",
                                rel,
                                f"Tier-2 file must not declare or reference Tier-3 enterprise term `{iri}`",
                            )
                        )
                    if iri.startswith(FLEET_NS):
                        local = iri[len(FLEET_NS) :]
                        if FORBIDDEN_TIER2_TOKEN_RE.search(local):
                            findings.append(
                                OntologyFinding(
                                    "ONT_FORBIDDEN_CONCEPT",
                                    rel,
                                    f"forbidden legacy/CRD/run-state term `{iri}` in Tier-2 ontology",
                                )
                            )
            if isinstance(s, URIRef):
                s_iri = str(s)
                if not s_iri.startswith(ALLOWED_TIER2_SUBJECT_PREFIXES):
                    if not s_iri.startswith((K_NS, EX_NS)):
                        findings.append(
                            OntologyFinding(
                                "ONT_TIER3_DOMAIN_TERM",
                                rel,
                                f"Tier-2 subject `{s_iri}` lies outside the `fleet:` platform namespace",
                            )
                        )

        # 2. Inspect raw non-comment text for forbidden W7 proper names (fixtures/*/names.txt + legacy).
        for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m_w7 = w7_re.search(raw_line)
            if m_w7:
                findings.append(
                    OntologyFinding(
                        "ONT_W7_FORBIDDEN_NAME",
                        f"{rel}:{line_no}",
                        f"installation/Factory/Stream proper name `{m_w7.group(0)}` violates W7 in Tier-2 ontology",
                    )
                )

    return findings


def check_schema_parity(root: Path, platform_graph: Graph) -> list[OntologyFinding]:
    findings: list[OntologyFinding] = []
    inst_schema = _load_json(root / "schemas" / "installation.schema.json")
    stream_schema = _load_json(root / "schemas" / "stream.schema.json")
    adapter_schema = _load_json(root / "schemas" / "adapter.schema.json")

    stream_props = stream_schema["properties"]["stream"]["properties"]
    adapter_props = adapter_schema["properties"]["adapter"]["properties"]
    usage_props = inst_schema["properties"]["installation"]["properties"]["core"]["properties"]["usageKinds"]["properties"]

    schema_usage_units = {
        key: usage_props[key]["properties"]["unit"]["const"]
        for key in ("cpu", "memory", "storage", "ownNode")
    }

    expected_schemes: list[tuple[str, URIRef, set[str]]] = [
        ("stream.lifecycle", FLEET.StreamLifecycle, set(stream_props["lifecycle"]["enum"])),
        ("stream.access", FLEET.StreamAccess, set(stream_props["access"]["enum"])),
        ("stream.pool", FLEET.StreamPool, set(stream_props["pool"]["enum"])),
        ("stream.runtime", FLEET.StreamRuntime, set(stream_props["runtime"]["enum"])),
        ("adapter.lifecycle", FLEET.BindingAdapterLifecycle, set(adapter_props["lifecycle"]["enum"])),
        ("adapter.kind", FLEET.BindingAdapterKind, set(adapter_props["kind"]["enum"])),
        ("core.usageKinds.*.unit", FLEET.UsageUnit, set(schema_usage_units.values())),
    ]

    for label, scheme_iri, expected in expected_schemes:
        observed = _scheme_notations(platform_graph, scheme_iri)
        if observed != expected:
            findings.append(
                OntologyFinding(
                    "ONT_SCHEMA_PARITY_MISMATCH",
                    "ontology/platform.ttl",
                    f"`{scheme_iri}` notations {sorted(observed)} != schema `{label}` values {sorted(expected)}",
                )
            )

    # Verify each canonical UsageKind individual binds the exact schema unit for its key.
    observed_usage_map: dict[str, str] = {}
    for uk in platform_graph.subjects(RDF.type, FLEET.UsageKind):
        key_val = platform_graph.value(uk, FLEET.usageKindKey)
        unit_node = platform_graph.value(uk, FLEET.usageUnit)
        unit_notation = platform_graph.value(unit_node, SKOS.notation) if unit_node is not None else None
        if key_val is not None and unit_notation is not None:
            observed_usage_map[str(key_val)] = str(unit_notation)
    if observed_usage_map != schema_usage_units:
        findings.append(
            OntologyFinding(
                "ONT_SCHEMA_PARITY_MISMATCH",
                "ontology/platform.ttl",
                f"UsageKind key->unit bindings {sorted(observed_usage_map.items())} != schema {sorted(schema_usage_units.items())}",
            )
        )

    # Verify Tier-3 compatibility marks exist in Tier 2.
    for mark in REQUIRED_TIER3_MARKS:
        iri = FLEET[mark]
        if (iri, RDF.type, None) not in platform_graph:
            findings.append(
                OntologyFinding(
                    "ONT_TIER3_MARK_MISSING",
                    "ontology/platform.ttl",
                    f"missing required Tier-3 compatibility predicate `{iri}`",
                )
            )

    # Verify the five platform authority actions are declared in Tier 2.
    declared_actions: set[str] = set()
    for act in platform_graph.subjects(RDF.type, FLEET.PlatformAction):
        name_lit = platform_graph.value(act, FLEET.actionName)
        if name_lit is not None:
            declared_actions.add(str(name_lit))
    if declared_actions != set(REQUIRED_PLATFORM_ACTIONS):
        findings.append(
            OntologyFinding(
                "ONT_PLATFORM_ACTIONS_MISMATCH",
                "ontology/platform.ttl",
                f"declared PlatformAction set {sorted(declared_actions)} != required {sorted(REQUIRED_PLATFORM_ACTIONS)}",
            )
        )

    return findings


def validate_cross_tier_composition(
    profile: Graph,
    tier1: Graph,
    tier2: Graph,
    tier3_ttl: str,
    *,
    tier3_label: str,
    tier3_namespace: str,
    tier4_ttl: str | None = None,
) -> list[OntologyFinding]:
    findings: list[OntologyFinding] = []
    tier3 = Graph()
    try:
        tier3.parse(data=tier3_ttl, format="turtle")
    except Exception as exc:  # noqa: BLE001
        return [OntologyFinding("ONT_TURTLE_SYNTAX", tier3_label, f"Tier-3 Turtle parse failed: {exc}")]

    # Tier 3 must never declare subjects in Tier-1 (`k:`) or Tier-2 (`fleet:`) namespaces.
    for s in set(tier3.subjects()):
        if isinstance(s, URIRef):
            s_iri = str(s)
            if s_iri.startswith(K_NS) or s_iri.startswith(FLEET_NS):
                findings.append(
                    OntologyFinding(
                        "ONT_TIER3_REDECLARATION",
                        tier3_label,
                        f"Tier-3 ontology must not declare Tier-1/Tier-2 term `{s_iri}`",
                    )
                )
            elif not s_iri.startswith(tier3_namespace):
                findings.append(
                    OntologyFinding(
                        "ONT_TIER3_NAMESPACE",
                        tier3_label,
                        f"Tier-3 subject `{s_iri}` lies outside declared enterprise namespace `{tier3_namespace}`",
                    )
                )

    # Disjointness across Tier-1, Tier-2, and Tier-3 declared IRI subjects.
    t1_subjects = {str(s) for s in tier1.subjects() if isinstance(s, URIRef)}
    t2_subjects = {str(s) for s in tier2.subjects() if isinstance(s, URIRef)}
    t3_subjects = {str(s) for s in tier3.subjects() if isinstance(s, URIRef)}
    if t1_subjects & t2_subjects:
        findings.append(
            OntologyFinding(
                "ONT_TIER_OVERLAP",
                tier3_label,
                f"Tier-1 and Tier-2 overlap on IRIs: {sorted(t1_subjects & t2_subjects)}",
            )
        )
    if t1_subjects & t3_subjects:
        findings.append(
            OntologyFinding(
                "ONT_TIER3_REDECLARATION",
                tier3_label,
                f"Tier-1 and Tier-3 overlap on IRIs: {sorted(t1_subjects & t3_subjects)}",
            )
        )
    if t2_subjects & t3_subjects:
        findings.append(
            OntologyFinding(
                "ONT_TIER3_REDECLARATION",
                tier3_label,
                f"Tier-2 and Tier-3 overlap on IRIs: {sorted(t2_subjects & t3_subjects)}",
            )
        )

    # Tier-3 must conform to the shared SHACL profile (O7).
    for msg in _run_shacl(profile, tier3, data_half=False):
        findings.append(OntologyFinding("ONT_SHACL_PROFILE", tier3_label, msg))

    # Merge Tier 1 + Tier 2 + Tier 3 (+ optional Tier 4) and validate data conformance against Tier 2 + Tier 3 shapes.
    merged = Graph()
    merged += tier1
    merged += tier2
    merged += tier3
    if tier4_ttl is not None:
        tier4 = Graph()
        tier4.parse(data=tier4_ttl, format="turtle")
        merged += tier4

    shapes_t2_t3 = Graph()
    shapes_t2_t3 += tier2
    shapes_t2_t3 += tier3
    if not findings:
        for msg in _run_shacl(shapes_t2_t3, merged, data_half=True):
            findings.append(OntologyFinding("ONT_SHACL_DATA", tier3_label, msg))

    # Verify Tier-3 references to Tier-2 classification/row-rule individuals resolve inside Tier 2.
    for cls, _, obj in tier3.triples((None, FLEET.einstufung, None)):
        if (obj, RDF.type, FLEET.Einstufung) not in tier2:
            findings.append(
                OntologyFinding(
                    "ONT_TIER2_REF_UNRESOLVED",
                    tier3_label,
                    f"`{cls}` references unknown Tier-2 classification `{obj}`",
                )
            )
    for cls, _, obj in tier3.triples((None, FLEET.zeilenregel, None)):
        if (obj, RDF.type, FLEET.Zeilenregel) not in tier2:
            findings.append(
                OntologyFinding(
                    "ONT_TIER2_REF_UNRESOLVED",
                    tier3_label,
                    f"`{cls}` references unknown Tier-2 row rule `{obj}`",
                )
            )

    return findings


def validate_repository(root: Path) -> list[OntologyFinding]:
    findings: list[OntologyFinding] = []
    ont_dir = root / "ontology"
    profile_path = ont_dir / "shacl-profile.ttl"
    platform_path = ont_dir / "platform.ttl"
    shapes_path = ont_dir / "shapes" / "platform.ttl"

    profile = _parse_turtle_file(profile_path, "ontology/shacl-profile.ttl", findings)
    platform_graph = _parse_turtle_file(platform_path, "ontology/platform.ttl", findings)
    shapes_graph = _parse_turtle_file(shapes_path, "ontology/shapes/platform.ttl", findings)
    tier1_graph, tier1_findings = check_tier1_pin(root)
    findings.extend(tier1_findings)

    if profile is None or platform_graph is None or shapes_graph is None:
        return sorted(findings, key=lambda f: (f.path, f.code, f.message))

    tier2_files = [
        ("ontology/platform.ttl", platform_path, platform_graph),
        ("ontology/shapes/platform.ttl", shapes_path, shapes_graph),
    ]

    # 1. Shared SHACL profile conformance (per-file and merged Tier 2).
    merged_tier2 = Graph()
    for rel, _, g in tier2_files:
        for msg in _run_shacl(profile, g, data_half=False):
            findings.append(OntologyFinding("ONT_SHACL_PROFILE", rel, msg))
        merged_tier2 += g
    seen_profile_msgs = {f.message for f in findings if f.code == "ONT_SHACL_PROFILE"}
    for msg in _run_shacl(profile, merged_tier2, data_half=False):
        if msg not in seen_profile_msgs:
            findings.append(OntologyFinding("ONT_SHACL_PROFILE", "ontology/ (merged)", msg))

    # 2. Tier-2 data conforms to Tier-2 SHACL shapes.
    if not any(f.code == "ONT_SHACL_PROFILE" for f in findings):
        for msg in _run_shacl(merged_tier2, merged_tier2, data_half=True):
            findings.append(OntologyFinding("ONT_SHACL_DATA", "ontology/ (merged)", msg))

    # 3. Disjoint-tier boundary guards and W7 universality.
    findings.extend(check_tier2_boundaries(root, tier2_files))

    # 4. 1-to-1 schema-to-ontology parity.
    findings.extend(check_schema_parity(root, platform_graph))

    # 5. Cross-tier composition for Enterprise A (`ex:`) + Tier 4, and Enterprise B (multi-enterprise reuse).
    if tier1_graph is not None and not findings:
        findings.extend(
            validate_cross_tier_composition(
                profile,
                tier1_graph,
                merged_tier2,
                SYNTHETIC_TIER3_ENTERPRISE_A,
                tier3_label="synthetic-tier3-enterprise-a",
                tier3_namespace=EX_NS,
                tier4_ttl=SYNTHETIC_TIER4_INSTANCES,
            )
        )
        findings.extend(
            validate_cross_tier_composition(
                profile,
                tier1_graph,
                merged_tier2,
                SYNTHETIC_TIER3_ENTERPRISE_B,
                tier3_label="synthetic-tier3-enterprise-b",
                tier3_namespace="https://second-enterprise.example.org/ontology/core#",
                tier4_ttl=SYNTHETIC_TIER4_INSTANCES,
            )
        )

    return sorted(findings, key=lambda f: (f.path, f.code, f.message))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate Tier-2 Platform Ontology and four-tier contract.")
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root directory.")
    args = parser.parse_args(argv)
    findings = validate_repository(args.root.resolve())
    if findings:
        for finding in findings:
            print(finding.format(), file=sys.stderr)
        print(f"ontology: FAILED with {len(findings)} finding(s)", file=sys.stderr)
        return 1
    print("ontology: OK (Tier-2 SHACL profile, boundary guards, schema parity, and multi-enterprise 4-tier composition)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
