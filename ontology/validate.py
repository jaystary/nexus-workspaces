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
from rdflib import Graph, Literal, Namespace, OWL, RDF, RDFS, URIRef
from rdflib.collection import Collection

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "tools" / "check-rules") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools" / "check-rules"))

from check_rules import build_w7_forbidden_regex, load_w7_forbidden_names  # noqa: E402

K_NS = "https://nexus.example.org/kernel#"
FLEET_NS = "https://fabrik.example.org/ontologie/fleet#"
EX_NS = "https://fabrik.example.org/ontologie/referenz#"
TIER2_ONTOLOGY_IRI = "https://fabrik.example.org/ontologie/plattform"
SH = Namespace("http://www.w3.org/ns/shacl#")
SKOS = Namespace("http://www.w3.org/2004/02/skos/core#")
FLEET = Namespace(FLEET_NS)

ALLOWED_TIER2_STD_PREFIXES: tuple[str, ...] = (
    FLEET_NS,
    "http://www.w3.org/1999/02/22-rdf-syntax-ns#",
    "http://www.w3.org/2000/01/rdf-schema#",
    "http://www.w3.org/2002/07/owl#",
    "http://www.w3.org/2004/02/skos/core#",
    "http://www.w3.org/2001/XMLSchema#",
    "http://www.w3.org/ns/shacl#",
)

REQUIRED_TIER3_MARKS: dict[str, tuple[URIRef, URIRef | None]] = {
    "einstufung": (OWL.ObjectProperty, FLEET.Einstufung),
    "personenbezogen": (OWL.AnnotationProperty, None),
    "zeilenregel": (OWL.ObjectProperty, FLEET.Zeilenregel),
    "feld": (OWL.AnnotationProperty, None),
}

REQUIRED_PLATFORM_ACTIONS: tuple[str, ...] = (
    "StartCapability",
    "AnswerHold",
    "CapabilityNutzen",
    "CreateCapabilityRecord",
    "UpdateCapabilityRecord",
)

REQUIRED_NODE_SHAPE_TARGETS: tuple[URIRef, ...] = (
    FLEET.Factory,
    FLEET.Stream,
    FLEET.Task,
    FLEET.BindingAdapter,
    FLEET.DataClass,
    FLEET.UsageKind,
    FLEET.PlatformAction,
    FLEET.DatensatzVerweis,
)

FORBIDDEN_TIER2_INSTANCE_CLASSES: frozenset[URIRef] = frozenset(
    {
        FLEET.Factory,
        FLEET.Stream,
        FLEET.Task,
        FLEET.BindingAdapter,
        FLEET.DataClass,
        FLEET.DatensatzVerweis,
    }
)

SCHEMA_DECLARATION_TYPES: frozenset[URIRef] = frozenset(
    {
        OWL.Class,
        OWL.Ontology,
        OWL.ObjectProperty,
        OWL.DatatypeProperty,
        OWL.AnnotationProperty,
        RDFS.Class,
        RDF.Property,
        SH.NodeShape,
        SH.PropertyShape,
        SKOS.ConceptScheme,
    }
)

CAMEL_TOKEN_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|$)|[A-Z]?[a-z]+|[0-9]+")
FORBIDDEN_SINGLE_TOKENS: frozenset[str] = frozenset(
    {
        "cell",
        "cells",
        "projektraum",
        "projektraeume",
        "laufstatus",
        "ausfuehrungstatus",
        "clusterweit",
    }
)
FORBIDDEN_TOKEN_PAIRS: frozenset[tuple[str, str]] = frozenset(
    {
        ("cell", "placement"),
        ("project", "space"),
        ("run", "state"),
        ("ist", "art"),
        ("lauf", "status"),
        ("ausfuehrung", "status"),
    }
)

# Synthetic Tier-3 Enterprise A (`ex:`) fixture proving IRI compatibility with nexus-enterprise
# and Tier-1 `k:Reference` SHACL shape enforcement in cross-tier composition.
SYNTHETIC_TIER3_ENTERPRISE_A = """\
@prefix ex: <https://fabrik.example.org/ontologie/referenz#> .
@prefix fleet: <https://fabrik.example.org/ontologie/fleet#> .
@prefix k: <https://nexus.example.org/kernel#> .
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

ex:agreementDigest a owl:DatatypeProperty ;
    rdfs:domain ex:Agreement ;
    rdfs:range xsd:string ;
    fleet:feld "digest" .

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
    ] ;
    sh:property [
        sh:path ex:agreementDigest ;
        sh:minCount 1 ;
        sh:maxCount 1 ;
        sh:node k:Reference ;
    ] .

ex:agreement-001 a ex:Agreement ;
    ex:agreementCode "agr-001" ;
    ex:agreementDigest "sha256:0000000000000000000000000000000000000000000000000000000000000001" .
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
    fleet:decideName "rec-001" ;
    fleet:decideRevision "rev-1" ;
    fleet:decideDigest "sha256:0000000000000000000000000000000000000000000000000000000000000001" .
"""


@dataclass(frozen=True)
class OntologyFinding:
    code: str
    path: str
    message: str

    def format(self) -> str:
        return f"{self.code} {self.path}: {self.message}"


def _has_forbidden_tier2_token(local_name: str) -> bool:
    tokens = [tok.lower() for tok in CAMEL_TOKEN_RE.findall(local_name)]
    if any(tok in FORBIDDEN_SINGLE_TOKENS for tok in tokens):
        return True
    return any((tokens[i], tokens[i + 1]) in FORBIDDEN_TOKEN_PAIRS for i in range(len(tokens) - 1))


def _run_shacl(shapes: Graph, data: Graph, *, data_half: bool) -> list[str]:
    try:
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
    except Exception as exc:  # noqa: BLE001
        return [f"SHACL validator error: {exc}"]
    messages = sorted(
        (f"{results.value(r, SH.focusNode)}: " if data_half else "")
        + str(results.value(r, SH.resultMessage))
        for r in results.subjects(RDF.type, SH.ValidationResult)
    )
    if not conforms and not messages:
        messages.append("SHACL validation failed without a result message")
    return messages


def _load_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("JSON root must be an object")
    return data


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
    pin_rel = "fixtures/kernel-contract/kernel-pin.json"
    pin_path = root / "fixtures" / "kernel-contract" / "kernel-pin.json"
    if not pin_path.is_file() or pin_path.is_symlink():
        findings.append(OntologyFinding("ONT_TIER1_PIN_MISSING", pin_rel, "missing kernel pin file"))
        return None, findings
    try:
        pin = _load_json(pin_path)
    except (OSError, ValueError) as exc:
        findings.append(OntologyFinding("ONT_TIER1_PIN_INVALID", pin_rel, f"malformed kernel pin JSON: {exc}"))
        return None, findings
    vocab = pin.get("vocabulary")
    if not isinstance(vocab, dict):
        findings.append(OntologyFinding("ONT_TIER1_PIN_MISSING", pin_rel, "missing `vocabulary` pin entry"))
        return None, findings
    vendored_rel = vocab.get("vendored_path")
    expected_sha = vocab.get("sha256")
    if not isinstance(vendored_rel, str) or not isinstance(expected_sha, str):
        findings.append(OntologyFinding("ONT_TIER1_PIN_MISSING", pin_rel, "incomplete `vocabulary` pin entry"))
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
    tier1_graph: Graph | None = None,
) -> list[OntologyFinding]:
    findings: list[OntologyFinding] = []
    w7_names, w7_meta_findings = load_w7_forbidden_names(root)
    for mf in w7_meta_findings:
        findings.append(OntologyFinding("ONT_W7_METADATA", mf.path, mf.message))
    w7_re = build_w7_forbidden_regex(w7_names)

    tier1_defined: set[URIRef] = (
        {s for s in tier1_graph.subjects() if isinstance(s, URIRef)} if tier1_graph is not None else set()
    )

    for rel, path, graph in tier2_files:
        # 1. Inspect every RDF triple for Tier-1 (`k:`), Tier-3/foreign IRIs, concrete instances, and retired concepts.
        for s, p, o in graph:
            if isinstance(s, URIRef):
                s_iri = str(s)
                if s_iri.startswith(K_NS):
                    findings.append(
                        OntologyFinding(
                            "ONT_TIER1_REDECLARATION",
                            rel,
                            f"Tier-2 file must not declare or redefine Tier-1 kernel subject `{s_iri}`",
                        )
                    )
                elif s_iri.startswith(EX_NS):
                    findings.append(
                        OntologyFinding(
                            "ONT_TIER3_DOMAIN_TERM",
                            rel,
                            f"Tier-2 file must not declare Tier-3 enterprise subject `{s_iri}`",
                        )
                    )
                elif s_iri != TIER2_ONTOLOGY_IRI and not s_iri.startswith(FLEET_NS):
                    findings.append(
                        OntologyFinding(
                            "ONT_TIER3_DOMAIN_TERM",
                            rel,
                            f"Tier-2 subject `{s_iri}` lies outside `{FLEET_NS}` and `{TIER2_ONTOLOGY_IRI}`",
                        )
                    )

            for role, term in (("predicate", p), ("object", o)):
                if not isinstance(term, URIRef):
                    continue
                iri = str(term)
                if iri.startswith(K_NS):
                    if role == "predicate" or term not in tier1_defined:
                        findings.append(
                            OntologyFinding(
                                "ONT_TIER1_REF_UNKNOWN",
                                rel,
                                f"Tier-2 {role} references undeclared or non-readonly Tier-1 kernel term `{iri}`",
                            )
                        )
                elif iri.startswith(EX_NS):
                    findings.append(
                        OntologyFinding(
                            "ONT_TIER3_DOMAIN_TERM",
                            rel,
                            f"Tier-2 file must not reference Tier-3 enterprise term `{iri}`",
                        )
                    )
                elif iri != TIER2_ONTOLOGY_IRI and not iri.startswith(ALLOWED_TIER2_STD_PREFIXES):
                    findings.append(
                        OntologyFinding(
                            "ONT_TIER3_DOMAIN_TERM",
                            rel,
                            f"Tier-2 {role} `{iri}` lies outside standard W3C vocabularies and `{FLEET_NS}`",
                        )
                    )

            for term in (s, p, o):
                if isinstance(term, URIRef):
                    iri = str(term)
                    if iri.startswith(FLEET_NS):
                        local = iri[len(FLEET_NS) :]
                        if _has_forbidden_tier2_token(local):
                            findings.append(
                                OntologyFinding(
                                    "ONT_FORBIDDEN_CONCEPT",
                                    rel,
                                    f"forbidden legacy/CRD/run-state term `{iri}` in Tier-2 ontology",
                                )
                            )

            if p == RDF.type and o in FORBIDDEN_TIER2_INSTANCE_CLASSES:
                findings.append(
                    OntologyFinding(
                        "ONT_TIER2_CONCRETE_INSTANCE",
                        rel,
                        f"Tier-2 file must not declare concrete Tier-4 instance `{s}` of `{o}`",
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


def _property_shape_in_list(shapes_graph: Graph, prop_iri: URIRef) -> list[Any] | None:
    for prop_shape in shapes_graph.subjects(SH.path, prop_iri):
        in_head = shapes_graph.value(prop_shape, SH["in"])
        if in_head is not None:
            return list(Collection(shapes_graph, in_head))
    return None


def check_schema_parity(
    root: Path,
    platform_graph: Graph,
    shapes_graph: Graph,
) -> list[OntologyFinding]:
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

    expected_schemes: list[tuple[str, URIRef, URIRef, set[str]]] = [
        ("stream.lifecycle", FLEET.StreamLifecycle, FLEET.streamLifecycle, set(stream_props["lifecycle"]["enum"])),
        ("stream.access", FLEET.StreamAccess, FLEET.streamAccess, set(stream_props["access"]["enum"])),
        ("stream.pool", FLEET.StreamPool, FLEET.streamPool, set(stream_props["pool"]["enum"])),
        ("stream.runtime", FLEET.StreamRuntime, FLEET.streamRuntime, set(stream_props["runtime"]["enum"])),
        (
            "adapter.lifecycle",
            FLEET.BindingAdapterLifecycle,
            FLEET.adapterLifecycle,
            set(adapter_props["lifecycle"]["enum"]),
        ),
        ("adapter.kind", FLEET.BindingAdapterKind, FLEET.adapterKind, set(adapter_props["kind"]["enum"])),
        ("core.usageKinds.*.unit", FLEET.UsageUnit, FLEET.usageUnit, set(schema_usage_units.values())),
    ]

    for label, scheme_iri, prop_iri, expected in expected_schemes:
        in_scheme = sorted(platform_graph.subjects(SKOS.inScheme, scheme_iri), key=str)
        typed_members = sorted(platform_graph.subjects(RDF.type, scheme_iri), key=str)
        if in_scheme != typed_members:
            findings.append(
                OntologyFinding(
                    "ONT_SCHEMA_PARITY_MISMATCH",
                    "ontology/platform.ttl",
                    f"`{scheme_iri}` skos:inScheme members {[str(x) for x in in_scheme]} != rdf:type members {[str(x) for x in typed_members]}",
                )
            )
        notations_list: list[str] = []
        for concept in in_scheme:
            c_notations = [str(lit) for lit in platform_graph.objects(concept, SKOS.notation)]
            if len(c_notations) != 1:
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/platform.ttl",
                        f"concept `{concept}` in `{scheme_iri}` must declare exactly 1 skos:notation, found {c_notations}",
                    )
                )
            else:
                notations_list.append(c_notations[0])
        if (
            len(in_scheme) != len(expected)
            or len(notations_list) != len(set(notations_list))
            or set(notations_list) != expected
        ):
            findings.append(
                OntologyFinding(
                    "ONT_SCHEMA_PARITY_MISMATCH",
                    "ontology/platform.ttl",
                    f"`{scheme_iri}` notations {sorted(notations_list)} (count {len(in_scheme)}) != 1-to-1 schema `{label}` values {sorted(expected)}",
                )
            )
        sh_in_items = _property_shape_in_list(shapes_graph, prop_iri)
        if sh_in_items is None or len(sh_in_items) != len(set(sh_in_items)) or set(sh_in_items) != set(in_scheme):
            findings.append(
                OntologyFinding(
                    "ONT_SCHEMA_PARITY_MISMATCH",
                    "ontology/shapes/platform.ttl",
                    f"property shape `{prop_iri}` sh:in {[str(x) for x in (sh_in_items or [])]} != canonical `{scheme_iri}` IRIs {[str(x) for x in in_scheme]}",
                )
            )

    # Verify exact 4 canonical UsageKind individuals bind exact schema units (1-to-1 bijection).
    usage_kinds = sorted(platform_graph.subjects(RDF.type, FLEET.UsageKind), key=str)
    observed_usage_map: dict[str, str] = {}
    duplicate_usage_key = False
    for uk in usage_kinds:
        keys = list(platform_graph.objects(uk, FLEET.usageKindKey))
        units = list(platform_graph.objects(uk, FLEET.usageUnit))
        if len(keys) != 1 or len(units) != 1:
            findings.append(
                OntologyFinding(
                    "ONT_SCHEMA_PARITY_MISMATCH",
                    "ontology/platform.ttl",
                    f"UsageKind `{uk}` must declare exactly 1 usageKindKey and 1 usageUnit",
                )
            )
            continue
        unit_notation = platform_graph.value(units[0], SKOS.notation)
        if unit_notation is None:
            findings.append(
                OntologyFinding(
                    "ONT_SCHEMA_PARITY_MISMATCH",
                    "ontology/platform.ttl",
                    f"UsageKind `{uk}` unit `{units[0]}` has no skos:notation",
                )
            )
            continue
        k_str = str(keys[0])
        if k_str in observed_usage_map:
            duplicate_usage_key = True
        observed_usage_map[k_str] = str(unit_notation)
    if (
        duplicate_usage_key
        or len(usage_kinds) != len(schema_usage_units)
        or observed_usage_map != schema_usage_units
    ):
        findings.append(
            OntologyFinding(
                "ONT_SCHEMA_PARITY_MISMATCH",
                "ontology/platform.ttl",
                f"UsageKind bindings (count {len(usage_kinds)}) {sorted(observed_usage_map.items())} != schema {sorted(schema_usage_units.items())}",
            )
        )

    # Verify required Tier-2 SHACL NodeShapes exist and target every core platform class.
    targeted_classes: set[URIRef] = set()
    for shape in shapes_graph.subjects(RDF.type, SH.NodeShape):
        for tc in shapes_graph.objects(shape, SH.targetClass):
            if isinstance(tc, URIRef):
                targeted_classes.add(tc)
    for target_cls in REQUIRED_NODE_SHAPE_TARGETS:
        if target_cls not in targeted_classes:
            findings.append(
                OntologyFinding(
                    "ONT_SHAPE_MISSING",
                    "ontology/shapes/platform.ttl",
                    f"missing required sh:NodeShape with sh:targetClass `{target_cls}`",
                )
            )

    # Verify frozen fleet:DatensatzVerweisShape predicates & required cardinalities.
    if (FLEET.DatensatzVerweisShape, RDF.type, SH.NodeShape) not in shapes_graph:
        findings.append(
            OntologyFinding(
                "ONT_SHAPE_MISSING",
                "ontology/shapes/platform.ttl",
                "missing required `fleet:DatensatzVerweisShape`",
            )
        )
    else:
        dv_props: dict[URIRef, Any] = {}
        for ps in shapes_graph.objects(FLEET.DatensatzVerweisShape, SH.property):
            path_val = shapes_graph.value(ps, SH.path)
            if isinstance(path_val, URIRef):
                dv_props[path_val] = ps
        for req_path, req_min in (
            (FLEET.decideName, 1),
            (FLEET.decideRevision, None),
            (FLEET.decideDigest, 1),
        ):
            ps = dv_props.get(req_path)
            if ps is None:
                findings.append(
                    OntologyFinding(
                        "ONT_SHAPE_MISSING",
                        "ontology/shapes/platform.ttl",
                        f"`fleet:DatensatzVerweisShape` missing frozen property `{req_path}`",
                    )
                )
            elif req_min is not None:
                mc = shapes_graph.value(ps, SH.minCount)
                if not isinstance(mc, Literal) or mc.toPython() != req_min:
                    findings.append(
                        OntologyFinding(
                            "ONT_SCHEMA_PARITY_MISMATCH",
                            "ontology/shapes/platform.ttl",
                            f"`fleet:DatensatzVerweisShape` property `{req_path}` must enforce sh:minCount {req_min}",
                        )
                    )

    # Verify Tier-3 compatibility marks exist with exact RDF property types and rdfs:range.
    for mark, (expected_type, expected_range) in REQUIRED_TIER3_MARKS.items():
        iri = FLEET[mark]
        if (iri, RDF.type, expected_type) not in platform_graph:
            findings.append(
                OntologyFinding(
                    "ONT_TIER3_MARK_MISSING",
                    "ontology/platform.ttl",
                    f"Tier-3 compatibility predicate `{iri}` must be typed `{expected_type}`",
                )
            )
        if expected_range is not None and (iri, RDFS.range, expected_range) not in platform_graph:
            findings.append(
                OntologyFinding(
                    "ONT_TIER3_MARK_MISSING",
                    "ontology/platform.ttl",
                    f"Tier-3 compatibility predicate `{iri}` must declare rdfs:range `{expected_range}`",
                )
            )

    # Verify all five platform authority actions preserve exact Risk Class 2 / non-reversible / "unbekannt" semantics.
    actions = sorted(platform_graph.subjects(RDF.type, FLEET.PlatformAction), key=str)
    declared_actions: list[str] = []
    for act in actions:
        name_lit = platform_graph.value(act, FLEET.actionName)
        risk_lit = platform_graph.value(act, FLEET.actionRiskClass)
        rev_lit = platform_graph.value(act, FLEET.actionReversible)
        obj_lit = platform_graph.value(act, FLEET.actionObjectKind)
        if name_lit is not None:
            declared_actions.append(str(name_lit))
        if (
            not isinstance(risk_lit, Literal)
            or risk_lit.toPython() != 2
            or not isinstance(rev_lit, Literal)
            or rev_lit.toPython() is not False
            or not isinstance(obj_lit, Literal)
            or str(obj_lit) != "unbekannt"
        ):
            findings.append(
                OntologyFinding(
                    "ONT_PLATFORM_ACTIONS_MISMATCH",
                    "ontology/platform.ttl",
                    f"PlatformAction `{act}` must preserve riskClass=2, reversible=false, objectKind='unbekannt'",
                )
            )
    if (
        len(actions) != len(REQUIRED_PLATFORM_ACTIONS)
        or len(declared_actions) != len(set(declared_actions))
        or set(declared_actions) != set(REQUIRED_PLATFORM_ACTIONS)
    ):
        findings.append(
            OntologyFinding(
                "ONT_PLATFORM_ACTIONS_MISMATCH",
                "ontology/platform.ttl",
                f"declared PlatformAction set {sorted(declared_actions)} (count {len(actions)}) != required {sorted(REQUIRED_PLATFORM_ACTIONS)}",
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
            if s_iri.startswith(K_NS) or s_iri.startswith(FLEET_NS) or s_iri == TIER2_ONTOLOGY_IRI:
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

    # Merge Tier 1 + Tier 2 + Tier 3 (+ optional Tier 4) and validate data conformance against
    # ALL three schema tiers (Tier 1 + Tier 2 + Tier 3 shapes) so sh:node k:* constraints execute.
    merged = Graph()
    merged += tier1
    merged += tier2
    merged += tier3
    if tier4_ttl is not None:
        tier4 = Graph()
        try:
            tier4.parse(data=tier4_ttl, format="turtle")
        except Exception as exc:  # noqa: BLE001
            findings.append(OntologyFinding("ONT_TURTLE_SYNTAX", f"{tier3_label}:tier4", f"Tier-4 Turtle parse failed: {exc}"))
            return findings
        for s in set(tier4.subjects()):
            if isinstance(s, URIRef):
                s_iri = str(s)
                if (
                    s_iri.startswith(K_NS)
                    or s_iri.startswith(FLEET_NS)
                    or s_iri.startswith(tier3_namespace)
                    or s_iri == TIER2_ONTOLOGY_IRI
                ):
                    findings.append(
                        OntologyFinding(
                            "ONT_TIER4_REDECLARATION",
                            f"{tier3_label}:tier4",
                            f"Tier-4 instance data must not declare Tier-1/2/3 subject `{s_iri}`",
                        )
                    )
        for s, _, o in tier4.triples((None, RDF.type, None)):
            if o in SCHEMA_DECLARATION_TYPES:
                findings.append(
                    OntologyFinding(
                        "ONT_TIER4_SCHEMA_DECLARATION",
                        f"{tier3_label}:tier4",
                        f"Tier-4 instance data must not declare schema/shape `{s}` of type `{o}`",
                    )
                )
        merged += tier4

    shapes_all = Graph()
    shapes_all += tier1
    shapes_all += tier2
    shapes_all += tier3
    if not findings:
        for msg in _run_shacl(shapes_all, merged, data_half=True):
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


def _discover_tier2_ttl_paths(ont_dir: Path, profile_path: Path) -> list[Path]:
    discovered: list[Path] = []
    if not ont_dir.is_dir():
        return discovered
    for path in sorted(ont_dir.rglob("*.ttl")):
        rel_parts = path.relative_to(ont_dir).parts
        if any(part.startswith(".") or part == "tests" or part == "__pycache__" for part in rel_parts):
            continue
        if path.resolve() == profile_path.resolve():
            continue
        discovered.append(path)
    return discovered


def validate_repository(root: Path) -> list[OntologyFinding]:
    findings: list[OntologyFinding] = []
    ont_dir = root / "ontology"
    profile_path = ont_dir / "shacl-profile.ttl"
    platform_path = ont_dir / "platform.ttl"
    shapes_path = ont_dir / "shapes" / "platform.ttl"

    profile = _parse_turtle_file(profile_path, "ontology/shacl-profile.ttl", findings)
    tier1_graph, tier1_findings = check_tier1_pin(root)
    findings.extend(tier1_findings)

    required_paths = [platform_path, shapes_path]
    discovered_paths = _discover_tier2_ttl_paths(ont_dir, profile_path)
    all_tier2_paths: list[Path] = []
    seen_paths: set[Path] = set()
    for p in required_paths + discovered_paths:
        if p not in seen_paths:
            seen_paths.add(p)
            all_tier2_paths.append(p)

    tier2_files: list[tuple[str, Path, Graph]] = []
    platform_graph: Graph | None = None
    shapes_graph: Graph | None = None
    for path in all_tier2_paths:
        rel = path.relative_to(root).as_posix()
        g = _parse_turtle_file(path, rel, findings)
        if g is None:
            continue
        tier2_files.append((rel, path, g))
        if path == platform_path:
            platform_graph = g
        elif path == shapes_path:
            shapes_graph = g

    if profile is None or platform_graph is None or shapes_graph is None:
        return sorted(findings, key=lambda f: (f.path, f.code, f.message))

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

    # 3. Disjoint-tier boundary guards and W7 universality across ALL discovered Tier-2 files.
    findings.extend(check_tier2_boundaries(root, tier2_files, tier1_graph))

    # 4. 1-to-1 schema-to-ontology parity, sh:in closure, required shapes, and platform actions.
    findings.extend(check_schema_parity(root, platform_graph, shapes_graph))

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
