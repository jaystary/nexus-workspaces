#!/usr/bin/env python3
# Feature: WS-ONT-1, WS-UX-3a, WS-UX-4a, WS-NC-5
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
from rdflib import Graph, Literal, Namespace, OWL, RDF, RDFS, URIRef, XSD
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
    FLEET.StreamTerminal,
    FLEET.StreamDesktop,
    FLEET.DesktopWorkVolume,
    FLEET.PushBrokerProfile,
    FLEET.PushBrokerCallerLabel,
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
        FLEET.StreamTerminal,
        FLEET.StreamDesktop,
        FLEET.DesktopWorkVolume,
        FLEET.PushBrokerProfile,
        FLEET.PushBrokerCallerLabel,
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

TIER4_FORBIDDEN_SHAPE_PREDICATES: frozenset[URIRef] = frozenset(
    {
        SH.targetClass,
        SH.targetNode,
        SH.targetSubjectsOf,
        SH.targetObjectsOf,
        SH.property,
        SH.path,
    }
)

CAMEL_TOKEN_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|[^A-Za-z]|$)|[A-Z]?[a-z]+|[0-9]+")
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

ex:agreementDisposition a owl:DatatypeProperty ;
    rdfs:domain ex:Agreement ;
    rdfs:range xsd:string ;
    fleet:feld "disposition" .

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
    ] ;
    sh:property [
        sh:path ex:agreementDisposition ;
        sh:maxCount 1 ;
        sh:node k:HoldDisposition ;
    ] .

ex:agreement-001 a ex:Agreement ;
    ex:agreementCode "agr-001" ;
    ex:agreementDigest "sha256:0000000000000000000000000000000000000000000000000000000000000001" ;
    ex:agreementDisposition "CONFIRM_WITNESS" .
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
    fleet:streamModelTokensPerDay 2000000 ;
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

inst:workvol-workbench a fleet:DesktopWorkVolume ;
    fleet:workVolumeMode fleet:DesktopWorkVolumeMode-persistent-per-user ;
    fleet:workVolumeSize "20Gi" .

inst:desktop-workbench a fleet:StreamDesktop ;
    fleet:desktopEnabled true ;
    fleet:desktopPath "/desktop/" ;
    fleet:desktopCodexMode fleet:DesktopCodexMode-pod ;
    fleet:desktopStorageMode fleet:DesktopStorageMode-ephemeral ;
    fleet:desktopRoutingJudge fleet:DesktopRoutingJudge-table-only ;
    fleet:desktopWorkVolume inst:workvol-workbench .

inst:terminal-workbench a fleet:StreamTerminal ;
    fleet:terminalNamespace "workbench" ;
    fleet:terminalService "terminal-broker" ;
    fleet:terminalPort 7681 ;
    fleet:terminalPath "/terminal/" ;
    fleet:terminalRole "developer" ;
    fleet:terminalMaxSessionsPerUser 4 ;
    fleet:terminalMaxTotalSessions 16 ;
    fleet:terminalWarmPoolSize 3 ;
    fleet:terminalIdleTimeoutMinutes 60 ;
    fleet:terminalAllowNativeAttach true ;
    fleet:terminalCockpitSplitPane true ;
    fleet:terminalDesktop inst:desktop-workbench .

inst:stream-workbench a fleet:Stream ;
    fleet:streamName "workbench" ;
    fleet:streamLifecycle fleet:StreamLifecycle-active ;
    fleet:streamAccess fleet:StreamAccess-gitops ;
    fleet:streamPool fleet:StreamPool-shared ;
    fleet:streamRuntime fleet:StreamRuntime-sandboxed ;
    fleet:streamUsesKernel true ;
    fleet:streamModelTokensPerDay 2000000 ;
    fleet:streamDataClass inst:class-normal ;
    fleet:belongsToFactory inst:factory-alpha ;
    fleet:streamTerminal inst:terminal-workbench .

inst:workvol-ephemeral a fleet:DesktopWorkVolume ;
    fleet:workVolumeMode fleet:DesktopWorkVolumeMode-ephemeral .

inst:desktop-ephemeral a fleet:StreamDesktop ;
    fleet:desktopEnabled true ;
    fleet:desktopPath "/desktop-eph/" ;
    fleet:desktopCodexMode fleet:DesktopCodexMode-pod ;
    fleet:desktopStorageMode fleet:DesktopStorageMode-ephemeral ;
    fleet:desktopRoutingJudge fleet:DesktopRoutingJudge-table-only ;
    fleet:desktopWorkVolume inst:workvol-ephemeral .

inst:terminal-ephemeral a fleet:StreamTerminal ;
    fleet:terminalNamespace "workbench-eph" ;
    fleet:terminalService "terminal-broker-eph" ;
    fleet:terminalPort 7681 ;
    fleet:terminalPath "/terminal-eph/" ;
    fleet:terminalRole "developer" ;
    fleet:terminalDesktop inst:desktop-ephemeral .

inst:stream-ephemeral a fleet:Stream ;
    fleet:streamName "ephemeral-wb" ;
    fleet:streamLifecycle fleet:StreamLifecycle-active ;
    fleet:streamAccess fleet:StreamAccess-gitops ;
    fleet:streamPool fleet:StreamPool-shared ;
    fleet:streamRuntime fleet:StreamRuntime-default ;
    fleet:streamUsesKernel false ;
    fleet:streamModelTokensPerDay 1000000 ;
    fleet:streamDataClass inst:class-normal ;
    fleet:belongsToFactory inst:factory-alpha ;
    fleet:streamTerminal inst:terminal-ephemeral .

inst:caller-label-app a fleet:PushBrokerCallerLabel ;
    fleet:callerLabelKey "app.kubernetes.io/name" ;
    fleet:callerLabelValue "intake-broker" .

inst:pushbroker-ingest a fleet:PushBrokerProfile ;
    fleet:pushBrokerZeroEgress true ;
    fleet:pushBrokerIngressPort 8080 ;
    fleet:pushBrokerAllowedCallerNamespace "intake-gateway" ;
    fleet:pushBrokerAllowedCallerPodSelector inst:caller-label-app ;
    fleet:pushBrokerAllowedCallerSpiffeId "spiffe://example.org/adapter/intake-broker" .

inst:stream-ingest a fleet:Stream ;
    fleet:streamName "ingest" ;
    fleet:streamLifecycle fleet:StreamLifecycle-active ;
    fleet:streamAccess fleet:StreamAccess-gitops ;
    fleet:streamPool fleet:StreamPool-shared ;
    fleet:streamRuntime fleet:StreamRuntime-sandboxed ;
    fleet:streamUsesKernel false ;
    fleet:streamModelTokensPerDay 0 ;
    fleet:streamDataClass inst:class-normal ;
    fleet:belongsToFactory inst:factory-alpha ;
    fleet:streamPushBroker inst:pushbroker-ingest .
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


def _build_w7_token_patterns(w7_names: set[str] | list[str]) -> list[tuple[str, ...]]:
    patterns: list[tuple[str, ...]] = []
    for name in sorted(w7_names):
        toks = tuple(tok.lower() for tok in CAMEL_TOKEN_RE.findall(name))
        if toks:
            patterns.append(toks)
    return patterns


def _find_w7_token_match(text: str, w7_patterns: list[tuple[str, ...]]) -> str | None:
    tokens = [tok.lower() for tok in CAMEL_TOKEN_RE.findall(text)]
    if not tokens:
        return None
    n = len(tokens)
    for pat in w7_patterns:
        k = len(pat)
        if k > n:
            continue
        for i in range(n - k + 1):
            if tuple(tokens[i : i + k]) == pat:
                return "-".join(pat)
    return None


def _collect_tier1_defined_terms(tier1_graph: Graph | None) -> set[URIRef]:
    if tier1_graph is None:
        return set()
    defined = {s for s in tier1_graph.subjects() if isinstance(s, URIRef)}
    for path_obj in tier1_graph.objects(None, SH.path):
        if isinstance(path_obj, URIRef) and str(path_obj).startswith(K_NS):
            defined.add(path_obj)
    return defined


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


HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SHORT_HEX_RE = re.compile(r"^[0-9a-f]{7,12}$")
EXPECTED_TIER1_SOURCE_PATH = "kernel/vocabulary/kernel.ttl"
EXPECTED_TIER1_VENDORED_PATH = "fixtures/kernel-contract/kernel.ttl"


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
    vocab_commit = vocab.get("commit")
    vocab_short = vocab.get("short_commit")
    source_rel = vocab.get("source_path")
    vendored_rel = vocab.get("vendored_path")
    expected_sha = vocab.get("sha256")
    if (
        not isinstance(vocab_commit, str)
        or not isinstance(vocab_short, str)
        or not isinstance(source_rel, str)
        or not isinstance(vendored_rel, str)
        or not isinstance(expected_sha, str)
    ):
        findings.append(OntologyFinding("ONT_TIER1_PIN_MISSING", pin_rel, "incomplete `vocabulary` pin entry"))
        return None, findings
    if source_rel != EXPECTED_TIER1_SOURCE_PATH or vendored_rel != EXPECTED_TIER1_VENDORED_PATH:
        findings.append(
            OntologyFinding(
                "ONT_TIER1_PIN_INVALID",
                pin_rel,
                f"unexpected `vocabulary` paths: source_path={source_rel!r}, vendored_path={vendored_rel!r}",
            )
        )
        return None, findings
    if not HEX40_RE.fullmatch(vocab_commit) or not SHORT_HEX_RE.fullmatch(vocab_short) or not vocab_commit.startswith(vocab_short):
        findings.append(
            OntologyFinding(
                "ONT_TIER1_PIN_INVALID",
                pin_rel,
                f"invalid `vocabulary` commit pin: commit={vocab_commit!r}, short_commit={vocab_short!r}",
            )
        )
        return None, findings
    if not HEX64_RE.fullmatch(expected_sha):
        findings.append(
            OntologyFinding(
                "ONT_TIER1_PIN_INVALID",
                pin_rel,
                f"invalid `vocabulary.sha256`: expected 64 lowercase hex chars, got {expected_sha!r}",
            )
        )
        return None, findings
    vendored_path = (root / vendored_rel).resolve()
    try:
        vendored_path.relative_to(root.resolve())
    except ValueError:
        findings.append(
            OntologyFinding(
                "ONT_TIER1_PIN_INVALID",
                pin_rel,
                f"`vocabulary.vendored_path` escapes repository root: {vendored_rel!r}",
            )
        )
        return None, findings
    raw_vendored = root / vendored_rel
    if not raw_vendored.is_file() or raw_vendored.is_symlink():
        findings.append(OntologyFinding("ONT_TIER1_PIN_MISSING", vendored_rel, "missing vendored Tier-1 kernel.ttl"))
        return None, findings
    actual_sha = hashlib.sha256(raw_vendored.read_bytes()).hexdigest()
    if actual_sha != expected_sha:
        findings.append(
            OntologyFinding(
                "ONT_TIER1_SHA_MISMATCH",
                vendored_rel,
                f"SHA-256 mismatch: expected {expected_sha}, got {actual_sha}",
            )
        )
        return None, findings
    graph = _parse_turtle_file(raw_vendored, vendored_rel, findings)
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
    w7_patterns = _build_w7_token_patterns(w7_names)

    tier1_defined = _collect_tier1_defined_terms(tier1_graph)

    merged_tier2 = Graph()
    for _, _, graph in tier2_files:
        merged_tier2 += graph

    if (URIRef(TIER2_ONTOLOGY_IRI), RDF.type, OWL.Ontology) not in merged_tier2:
        findings.append(
            OntologyFinding(
                "ONT_TIER2_ONTOLOGY_MISSING",
                "ontology/platform.ttl",
                f"Tier-2 ontology must declare `<{TIER2_ONTOLOGY_IRI}> a owl:Ontology`",
            )
        )

    forbidden_instance_classes: set[URIRef] = set(FORBIDDEN_TIER2_INSTANCE_CLASSES)
    while True:
        added = False
        for sub, _, sup in merged_tier2.triples((None, RDFS.subClassOf, None)):
            if isinstance(sub, URIRef) and sup in forbidden_instance_classes and sub not in forbidden_instance_classes:
                forbidden_instance_classes.add(sub)
                added = True
        if not added:
            break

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
                        w7_tok = _find_w7_token_match(local, w7_patterns)
                        if w7_tok is not None:
                            findings.append(
                                OntologyFinding(
                                    "ONT_W7_FORBIDDEN_NAME",
                                    rel,
                                    f"Tier-2 IRI `{iri}` embeds forbidden installation/Factory/Stream name `{w7_tok}` (W7)",
                                )
                            )

            if p == RDF.type and o in forbidden_instance_classes:
                findings.append(
                    OntologyFinding(
                        "ONT_TIER2_CONCRETE_INSTANCE",
                        rel,
                        f"Tier-2 file must not declare concrete Tier-4 instance `{s}` of `{o}`",
                    )
                )

            if isinstance(o, Literal):
                lit_text = str(o)
                m_lit = w7_re.search(lit_text)
                matched_lit = m_lit.group(0) if m_lit else _find_w7_token_match(lit_text, w7_patterns)
                if matched_lit:
                    findings.append(
                        OntologyFinding(
                            "ONT_W7_FORBIDDEN_NAME",
                            rel,
                            f"RDF literal on `{s}` `{p}` embeds forbidden installation/Factory/Stream name `{matched_lit}` (W7)",
                        )
                    )

        # 2. Inspect raw non-comment text for forbidden W7 proper names (fixtures/*/names.txt + legacy).
        for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m_w7 = w7_re.search(raw_line)
            matched_w7 = m_w7.group(0) if m_w7 else _find_w7_token_match(raw_line, w7_patterns)
            if matched_w7:
                findings.append(
                    OntologyFinding(
                        "ONT_W7_FORBIDDEN_NAME",
                        f"{rel}:{line_no}",
                        f"installation/Factory/Stream proper name `{matched_w7}` violates W7 in Tier-2 ontology",
                    )
                )

    return findings


def _property_shape_in_list(shapes_graph: Graph, target_cls: URIRef, prop_iri: URIRef) -> list[Any] | None:
    for node_shape in shapes_graph.subjects(SH.targetClass, target_cls):
        if (node_shape, RDF.type, SH.NodeShape) not in shapes_graph:
            continue
        for prop_shape in shapes_graph.objects(node_shape, SH.property):
            if shapes_graph.value(prop_shape, SH.path) == prop_iri:
                in_head = shapes_graph.value(prop_shape, SH["in"])
                if in_head is not None:
                    return list(Collection(shapes_graph, in_head))
    return None


SCHEMA_TYPE_TO_XSD: dict[str, URIRef] = {
    "string": XSD.string,
    "integer": XSD.integer,
    "boolean": XSD.boolean,
}
NEWLINE_GUARD_PATTERN = r"[\r\n]"
STANDARD_IGNORED_PROPERTIES: frozenset[URIRef] = frozenset({RDF.type, RDFS.label, RDFS.comment, SKOS.definition})
EXPECTED_STREAM_SHAPE_PATHS: frozenset[URIRef] = frozenset(
    {
        FLEET.streamName,
        FLEET.streamLifecycle,
        FLEET.streamAccess,
        FLEET.streamPool,
        FLEET.streamRuntime,
        FLEET.streamUsesKernel,
        FLEET.streamDataClass,
        FLEET.belongsToFactory,
        FLEET.streamModelTokensPerDay,
        FLEET.streamIsolatedConfirmationOrigin,
        FLEET.streamTerminal,
        FLEET.streamPushBroker,
    }
)


def _closed_node_shapes(shapes_graph: Graph, target_cls: URIRef) -> list[Any]:
    out: list[Any] = []
    for node_shape in shapes_graph.subjects(SH.targetClass, target_cls):
        if (node_shape, RDF.type, SH.NodeShape) not in shapes_graph:
            continue
        is_closed = any(isinstance(v, Literal) and v.toPython() is True for v in shapes_graph.objects(node_shape, SH.closed))
        if is_closed:
            out.append(node_shape)
    return sorted(out, key=str)


def _direct_property_shapes(shapes_graph: Graph, target_cls: URIRef) -> dict[URIRef, Any]:
    props: dict[URIRef, Any] = {}
    for node_shape in _closed_node_shapes(shapes_graph, target_cls):
        for prop_shape in shapes_graph.objects(node_shape, SH.property):
            path_val = shapes_graph.value(prop_shape, SH.path)
            if isinstance(path_val, URIRef):
                props[path_val] = prop_shape
    return props


def _inverse_property_shapes(shapes_graph: Graph, target_cls: URIRef) -> dict[URIRef, Any]:
    props: dict[URIRef, Any] = {}
    for node_shape in _closed_node_shapes(shapes_graph, target_cls):
        for prop_shape in shapes_graph.objects(node_shape, SH.property):
            path_val = shapes_graph.value(prop_shape, SH.path)
            if path_val is not None and not isinstance(path_val, URIRef):
                inv = shapes_graph.value(path_val, SH.inversePath)
                if isinstance(inv, URIRef):
                    props[inv] = prop_shape
    return props


def _resolve_schema_node(schema_doc: dict[str, Any], node: dict[str, Any], depth: int = 0) -> dict[str, Any]:
    if depth > 8:
        raise ValueError("JSON Schema $ref nesting exceeded maximum depth")
    if "$ref" not in node:
        return dict(node)
    ref = node["$ref"]
    if not isinstance(ref, str) or not ref.startswith("#/$defs/"):
        raise ValueError(f"unsupported local $ref in schema parity check: {ref!r}")
    def_name = ref[len("#/$defs/") :]
    target = schema_doc.get("$defs", {}).get(def_name)
    if not isinstance(target, dict):
        raise ValueError(f"unresolved local $ref target: {ref!r}")
    base = _resolve_schema_node(schema_doc, target, depth + 1)
    merged = dict(base)
    not_clauses: list[dict[str, Any]] = []
    if isinstance(base.get("not"), dict):
        not_clauses.append(base["not"])
    for k, v in node.items():
        if k == "$ref":
            continue
        if k == "not" and isinstance(v, dict):
            not_clauses.append(v)
        elif k == "propertyNames" and isinstance(v, dict) and isinstance(merged.get("propertyNames"), dict):
            pn = dict(merged["propertyNames"])
            pn.update(v)
            merged["propertyNames"] = pn
        else:
            merged[k] = v
    if len(not_clauses) == 1:
        merged["not"] = not_clauses[0]
    elif len(not_clauses) > 1:
        merged["_not_all"] = not_clauses
    return merged


def _literal_value(graph: Graph, node: Any, pred: URIRef) -> Any:
    val = graph.value(node, pred)
    if isinstance(val, Literal):
        return val.toPython()
    return None


def _not_has_values(shapes_graph: Graph, prop_shape: Any) -> set[Any]:
    out: set[Any] = set()
    for neg in shapes_graph.objects(prop_shape, SH["not"]):
        for hv in shapes_graph.objects(neg, SH.hasValue):
            if isinstance(hv, Literal):
                out.add(hv.toPython())
            else:
                out.add(hv)
    return out


REGEX_META_RE = re.compile(r"([.^$*+?{}\[\]\\|()])")


def _exact_const_regex(value: str) -> str:
    return "^" + REGEX_META_RE.sub(r"\\\1", value) + "$"


def _not_patterns(shapes_graph: Graph, prop_shape: Any) -> set[str]:
    out: set[str] = set()
    for neg in shapes_graph.objects(prop_shape, SH["not"]):
        # Only recognize pure `sh:not [ sh:pattern "..." ]` nodes with zero extra constraints
        # so an extra predicate like `sh:minLength 99` can never neutralize a guard (L2).
        preds = set(shapes_graph.predicates(neg, None))
        if preds != {SH.pattern}:
            continue
        pats = list(shapes_graph.objects(neg, SH.pattern))
        if len(pats) == 1 and isinstance(pats[0], Literal):
            out.add(str(pats[0]))
    return out


def _check_object_schema_parity(
    label: str,
    target_cls: URIRef,
    schema_doc: dict[str, Any],
    schema_obj: dict[str, Any],
    platform_graph: Graph,
    shapes_graph: Graph,
    findings: list[OntologyFinding],
    *,
    object_ranges: dict[str, URIRef] | None = None,
    map_fields: frozenset[str] = frozenset(),
) -> None:
    expected_props = schema_obj["properties"]
    required_fields = set(schema_obj.get("required", []))
    object_ranges = object_ranges or {}

    # 1. Exact 1-to-1 field bijection between platform.ttl rdfs:domain properties (`fleet:feld`)
    #    and schemas/stream.schema.json properties.
    domain_props = sorted(platform_graph.subjects(RDFS.domain, target_cls), key=str)
    feld_to_prop: dict[str, URIRef] = {}
    duplicate_feld = False
    for prop in domain_props:
        felds = [str(lit) for lit in platform_graph.objects(prop, FLEET.feld)]
        if len(felds) != 1:
            findings.append(
                OntologyFinding(
                    "ONT_SCHEMA_PARITY_MISMATCH",
                    "ontology/platform.ttl",
                    f"property `{prop}` on `{target_cls}` must declare exactly 1 fleet:feld, found {felds}",
                )
            )
            continue
        feld = felds[0]
        if feld in feld_to_prop:
            duplicate_feld = True
        feld_to_prop[feld] = prop

    if duplicate_feld or set(feld_to_prop.keys()) != set(expected_props.keys()):
        findings.append(
            OntologyFinding(
                "ONT_SCHEMA_PARITY_MISMATCH",
                "ontology/platform.ttl",
                f"`{target_cls}` fields {sorted(feld_to_prop.keys())} != schema `{label}` fields {sorted(expected_props.keys())}",
            )
        )
        return

    prop_shapes = _direct_property_shapes(shapes_graph, target_cls)
    if set(prop_shapes.keys()) != set(feld_to_prop.values()):
        findings.append(
            OntologyFinding(
                "ONT_SCHEMA_PARITY_MISMATCH",
                "ontology/shapes/platform.ttl",
                f"closed NodeShape for `{target_cls}` paths {sorted(str(x) for x in prop_shapes)} != domain properties {sorted(str(x) for x in feld_to_prop.values())}",
            )
        )

    for field_name, raw_field_schema in expected_props.items():
        prop_iri = feld_to_prop[field_name]
        ps = prop_shapes.get(prop_iri)
        if ps is None:
            findings.append(
                OntologyFinding(
                    "ONT_SCHEMA_PARITY_MISMATCH",
                    "ontology/shapes/platform.ttl",
                    f"closed NodeShape for `{target_cls}` missing sh:property for `{prop_iri}` (`{label}.{field_name}`)",
                )
            )
            continue

        resolved = _resolve_schema_node(schema_doc, raw_field_schema)
        is_array = resolved.get("type") == "array"
        is_map = field_name in map_fields
        val_schema = _resolve_schema_node(schema_doc, resolved["items"]) if is_array else resolved

        # Requiredness and minCount / maxCount parity.
        expected_min: int | None = None
        if field_name in required_fields:
            if is_array:
                expected_min = int(resolved.get("minItems", 1))
            elif is_map:
                expected_min = int(resolved.get("minProperties", 1))
            else:
                expected_min = 1
        actual_min = _literal_value(shapes_graph, ps, SH.minCount)
        if actual_min != expected_min:
            findings.append(
                OntologyFinding(
                    "ONT_SCHEMA_PARITY_MISMATCH",
                    "ontology/shapes/platform.ttl",
                    f"`{label}.{field_name}` ({prop_iri}) sh:minCount {actual_min!r} != expected {expected_min!r}",
                )
            )

        expected_max: int | None
        if is_array:
            expected_max = int(resolved["maxItems"]) if "maxItems" in resolved else None
        elif is_map:
            expected_max = None
        else:
            expected_max = 1
        actual_max = _literal_value(shapes_graph, ps, SH.maxCount)
        if actual_max != expected_max:
            findings.append(
                OntologyFinding(
                    "ONT_SCHEMA_PARITY_MISMATCH",
                    "ontology/shapes/platform.ttl",
                    f"`{label}.{field_name}` ({prop_iri}) sh:maxCount {actual_max!r} != expected {expected_max!r}",
                )
            )

        # Value type parity: sh:nodeKind sh:IRI + sh:class for object/enum fields, sh:datatype for scalars.
        if field_name in object_ranges:
            expected_cls = object_ranges[field_name]
            if shapes_graph.value(ps, SH.nodeKind) != SH.IRI:
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/shapes/platform.ttl",
                        f"`{label}.{field_name}` ({prop_iri}) sh:nodeKind {shapes_graph.value(ps, SH.nodeKind)!r} != {SH.IRI}",
                    )
                )
            if shapes_graph.value(ps, SH["class"]) != expected_cls:
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/shapes/platform.ttl",
                        f"`{label}.{field_name}` ({prop_iri}) sh:class {shapes_graph.value(ps, SH['class'])!r} != {expected_cls}",
                    )
                )
        elif val_schema.get("type") in SCHEMA_TYPE_TO_XSD:
            expected_xsd = SCHEMA_TYPE_TO_XSD[val_schema["type"]]
            if shapes_graph.value(ps, SH.datatype) != expected_xsd:
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/shapes/platform.ttl",
                        f"`{label}.{field_name}` ({prop_iri}) sh:datatype {shapes_graph.value(ps, SH.datatype)!r} != {expected_xsd}",
                    )
                )

        # Integer bounds parity.
        if "minimum" in val_schema:
            actual_min_inc = _literal_value(shapes_graph, ps, SH.minInclusive)
            if actual_min_inc != val_schema["minimum"]:
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/shapes/platform.ttl",
                        f"`{label}.{field_name}` ({prop_iri}) sh:minInclusive {actual_min_inc!r} != {val_schema['minimum']!r}",
                    )
                )
        if "maximum" in val_schema:
            actual_max_inc = _literal_value(shapes_graph, ps, SH.maxInclusive)
            if actual_max_inc != val_schema["maximum"]:
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/shapes/platform.ttl",
                        f"`{label}.{field_name}` ({prop_iri}) sh:maxInclusive {actual_max_inc!r} != {val_schema['maximum']!r}",
                    )
                )

        # String bounds and regex parity.
        if "minLength" in val_schema:
            actual_min_len = _literal_value(shapes_graph, ps, SH.minLength)
            if actual_min_len != val_schema["minLength"]:
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/shapes/platform.ttl",
                        f"`{label}.{field_name}` ({prop_iri}) sh:minLength {actual_min_len!r} != {val_schema['minLength']!r}",
                    )
                )
        if "maxLength" in val_schema:
            actual_max_len = _literal_value(shapes_graph, ps, SH.maxLength)
            if actual_max_len != val_schema["maxLength"]:
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/shapes/platform.ttl",
                        f"`{label}.{field_name}` ({prop_iri}) sh:maxLength {actual_max_len!r} != {val_schema['maxLength']!r}",
                    )
                )
        if "pattern" in val_schema:
            actual_pat = _literal_value(shapes_graph, ps, SH.pattern)
            if actual_pat != val_schema["pattern"]:
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/shapes/platform.ttl",
                        f"`{label}.{field_name}` ({prop_iri}) sh:pattern {actual_pat!r} != {val_schema['pattern']!r}",
                    )
                )

        # Exact const parity (e.g., pushBroker.zeroEgress == true).
        if "const" in resolved:
            actual_hv = _literal_value(shapes_graph, ps, SH.hasValue)
            if actual_hv != resolved["const"] or type(actual_hv) is not type(resolved["const"]):
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/shapes/platform.ttl",
                        f"`{label}.{field_name}` ({prop_iri}) sh:hasValue {actual_hv!r} != const {resolved['const']!r}",
                    )
                )

        # Exact defaultValue parity (scalar or SKOS concept notation).
        if "default" in resolved:
            expected_def = resolved["default"]
            actual_def_node = shapes_graph.value(ps, SH.defaultValue)
            if "enum" in resolved:
                def_notation = (
                    str(platform_graph.value(actual_def_node, SKOS.notation))
                    if isinstance(actual_def_node, URIRef)
                    and platform_graph.value(actual_def_node, SKOS.notation) is not None
                    else None
                )
                if def_notation != expected_def:
                    findings.append(
                        OntologyFinding(
                            "ONT_SCHEMA_PARITY_MISMATCH",
                            "ontology/shapes/platform.ttl",
                            f"`{label}.{field_name}` ({prop_iri}) sh:defaultValue notation {def_notation!r} != {expected_def!r}",
                        )
                    )
            else:
                actual_def = actual_def_node.toPython() if isinstance(actual_def_node, Literal) else None
                if actual_def != expected_def or type(actual_def) is not type(expected_def):
                    findings.append(
                        OntologyFinding(
                            "ONT_SCHEMA_PARITY_MISMATCH",
                            "ontology/shapes/platform.ttl",
                            f"`{label}.{field_name}` ({prop_iri}) sh:defaultValue {actual_def!r} != {expected_def!r}",
                        )
                    )

        # Negative `not` const/pattern parity (string const bans must use lexical `sh:pattern "^<escaped>$"`
        # rather than `sh:hasValue`, preventing rdflib `^^xsd:string` literal-equality bypasses).
        not_clauses = resolved.get("_not_all") or ([resolved["not"]] if isinstance(resolved.get("not"), dict) else [])
        for clause in not_clauses:
            if "const" in clause:
                if isinstance(clause["const"], str):
                    expected_pat = _exact_const_regex(clause["const"])
                    if expected_pat not in _not_patterns(shapes_graph, ps):
                        findings.append(
                            OntologyFinding(
                                "ONT_SCHEMA_PARITY_MISMATCH",
                                "ontology/shapes/platform.ttl",
                                f"`{label}.{field_name}` ({prop_iri}) missing lexical sh:not [ sh:pattern {expected_pat!r} ]",
                            )
                        )
                elif clause["const"] not in _not_has_values(shapes_graph, ps):
                    findings.append(
                        OntologyFinding(
                            "ONT_SCHEMA_PARITY_MISMATCH",
                            "ontology/shapes/platform.ttl",
                            f"`{label}.{field_name}` ({prop_iri}) missing sh:not [ sh:hasValue {clause['const']!r} ]",
                        )
                    )
            if "pattern" in clause:
                if clause["pattern"] not in _not_patterns(shapes_graph, ps):
                    findings.append(
                        OntologyFinding(
                            "ONT_SCHEMA_PARITY_MISMATCH",
                            "ontology/shapes/platform.ttl",
                            f"`{label}.{field_name}` ({prop_iri}) missing sh:not [ sh:pattern {clause['pattern']!r} ]",
                        )
                    )


ALLOWED_BRANCH_PREDICATES: frozenset[URIRef] = frozenset({SH.property, SH["not"]})
ALLOWED_BRANCH_PROP_PREDICATES: frozenset[URIRef] = frozenset(
    {SH.path, SH.minCount, SH.maxCount, SH.minInclusive, SH.maxInclusive, SH.pattern, SH.hasValue}
)


def _extract_branch_signature(shapes_graph: Graph, branch_node: Any) -> frozenset[tuple[Any, ...]]:
    """Extracts an exact structural signature for one SHACL branch inside sh:or / sh:xone."""
    atoms: set[tuple[Any, ...]] = set()
    for pred in set(shapes_graph.predicates(branch_node, None)):
        if pred not in ALLOWED_BRANCH_PREDICATES:
            atoms.add(("unexpected-branch-pred", pred))
    for ps in shapes_graph.objects(branch_node, SH.property):
        for pred in set(shapes_graph.predicates(ps, None)):
            if pred not in ALLOWED_BRANCH_PROP_PREDICATES:
                atoms.add(("unexpected-prop-pred", pred))
        path_val = shapes_graph.value(ps, SH.path)
        for pred, tag in (
            (SH.minCount, "minCount"),
            (SH.maxCount, "maxCount"),
            (SH.minInclusive, "minInclusive"),
            (SH.maxInclusive, "maxInclusive"),
            (SH.pattern, "pattern"),
        ):
            for obj in shapes_graph.objects(ps, pred):
                val = obj.toPython() if isinstance(obj, Literal) else obj
                atoms.add(("prop", path_val, tag, val))
        for hv in shapes_graph.objects(ps, SH.hasValue):
            hv_val = (type(hv.toPython()).__name__, hv.toPython()) if isinstance(hv, Literal) else ("iri", hv)
            atoms.add(("prop", path_val, "hasValue", hv_val))
    for neg in shapes_graph.objects(branch_node, SH["not"]):
        atoms.add(("not", _extract_branch_signature(shapes_graph, neg)))
    return frozenset(atoms)


def _node_shape_logic_sets(shapes_graph: Graph, target_cls: URIRef, logic_pred: URIRef) -> set[frozenset[frozenset[tuple[Any, ...]]]]:
    out: set[frozenset[frozenset[tuple[Any, ...]]]] = set()
    for node_shape in _closed_node_shapes(shapes_graph, target_cls):
        for head in shapes_graph.objects(node_shape, logic_pred):
            branches = frozenset(_extract_branch_signature(shapes_graph, b) for b in Collection(shapes_graph, head))
            out.add(branches)
    return out


def _check_cross_field_shape_parity(
    stream_obj_schema: dict[str, Any],
    terminal_def: dict[str, Any],
    work_volume_def: dict[str, Any],
    shapes_graph: Graph,
    findings: list[OntologyFinding],
) -> None:
    # 1. StreamShape cross-field rules: W26 (terminal XOR pushBroker), W5 (isolatedConfirmationOrigin -> no terminal),
    #    and WS-NC-5 / SPEC.md section 8.7 pushBroker invariants (exact set equality, zero silent skips).
    stream_ors = _node_shape_logic_sets(shapes_graph, FLEET.Stream, SH["or"])
    dep_schemas = stream_obj_schema.get("dependentSchemas", {})
    expected_stream_ors: set[frozenset[frozenset[tuple[Any, ...]]]] = set()
    if "pushBroker" not in dep_schemas.get("terminal", {}).get("not", {}).get("required", []):
        findings.append(
            OntologyFinding(
                "ONT_SCHEMA_PARITY_MISMATCH",
                "schemas/stream.schema.json",
                "missing expected W26 dependentSchemas.terminal.not.required=['pushBroker'] in stream.schema.json",
            )
        )
    else:
        w26_expected = frozenset(
            {
                frozenset({("prop", FLEET.streamTerminal, "maxCount", 0)}),
                frozenset({("prop", FLEET.streamPushBroker, "maxCount", 0)}),
            }
        )
        expected_stream_ors.add(w26_expected)
        if w26_expected not in stream_ors:
            findings.append(
                OntologyFinding(
                    "ONT_SCHEMA_PARITY_MISMATCH",
                    "ontology/shapes/platform.ttl",
                    "fleet:StreamShape missing W26 sh:or mutual exclusion between streamTerminal and streamPushBroker",
                )
            )
    has_w5_schema = any(
        clause.get("if", {}).get("properties", {}).get("isolatedConfirmationOrigin", {}).get("const") is True
        and "terminal" in clause.get("then", {}).get("not", {}).get("required", [])
        for clause in stream_obj_schema.get("allOf", [])
    )
    if not has_w5_schema:
        findings.append(
            OntologyFinding(
                "ONT_SCHEMA_PARITY_MISMATCH",
                "schemas/stream.schema.json",
                "missing expected W5 allOf isolatedConfirmationOrigin->not(terminal) rule in stream.schema.json",
            )
        )
    else:
        w5_expected = frozenset(
            {
                frozenset({("prop", FLEET.streamTerminal, "maxCount", 0)}),
                frozenset(
                    {
                        (
                            "not",
                            frozenset({("prop", FLEET.streamIsolatedConfirmationOrigin, "hasValue", ("bool", True))}),
                        )
                    }
                ),
            }
        )
        expected_stream_ors.add(w5_expected)
        if w5_expected not in stream_ors:
            findings.append(
                OntologyFinding(
                    "ONT_SCHEMA_PARITY_MISMATCH",
                    "ontology/shapes/platform.ttl",
                    "fleet:StreamShape missing W5 sh:or exclusion forbidding streamTerminal with isolatedConfirmationOrigin=true",
                )
            )
    pb_expected = frozenset(
        {
            frozenset({("prop", FLEET.streamPushBroker, "maxCount", 0)}),
            frozenset(
                {
                    ("prop", FLEET.streamRuntime, "hasValue", ("iri", FLEET["StreamRuntime-sandboxed"])),
                    ("prop", FLEET.streamUsesKernel, "hasValue", ("bool", False)),
                    ("prop", FLEET.streamModelTokensPerDay, "minCount", 1),
                    ("prop", FLEET.streamModelTokensPerDay, "hasValue", ("int", 0)),
                    (
                        "not",
                        frozenset({("prop", FLEET.streamIsolatedConfirmationOrigin, "hasValue", ("bool", True))}),
                    ),
                }
            ),
        }
    )
    expected_stream_ors.add(pb_expected)
    if pb_expected not in stream_ors:
        findings.append(
            OntologyFinding(
                "ONT_SCHEMA_PARITY_MISMATCH",
                "ontology/shapes/platform.ttl",
                "fleet:StreamShape missing SPEC.md section 8.7 sh:or invariants for streamPushBroker",
            )
        )
    if stream_ors != expected_stream_ors:
        findings.append(
            OntologyFinding(
                "ONT_SCHEMA_PARITY_MISMATCH",
                "ontology/shapes/platform.ttl",
                f"fleet:StreamShape sh:or rule count ({len(stream_ors)}) does not match exact expected cross-field set ({len(expected_stream_ors)})",
            )
        )

    # 2. StreamTerminalShape cross-field rules derived bidirectionally from streamTerminal.allOf (exact set).
    term_ors = _node_shape_logic_sets(shapes_graph, FLEET.StreamTerminal, SH["or"])
    expected_term_ors: set[frozenset[frozenset[tuple[Any, ...]]]] = set()
    field_to_prop = {
        "maxSessionsPerUser": FLEET.terminalMaxSessionsPerUser,
        "warmPoolSize": FLEET.terminalWarmPoolSize,
    }
    for idx, clause in enumerate(terminal_def.get("allOf", [])):
        if_block = clause.get("if", {})
        then_block = clause.get("then", {})
        # (a) desktop declared -> terminal.path != "/"
        if if_block.get("required") == ["desktop"] and then_block.get("properties", {}).get("path", {}).get("not", {}).get("const") == "/":
            desk_root_expected = frozenset(
                {
                    frozenset({("prop", FLEET.terminalDesktop, "maxCount", 0)}),
                    frozenset(
                        {
                            (
                                "not",
                                frozenset(
                                    {
                                        ("prop", FLEET.terminalPath, "minCount", 1),
                                        ("prop", FLEET.terminalPath, "pattern", "^/$"),
                                    }
                                ),
                            )
                        }
                    ),
                }
            )
            expected_term_ors.add(desk_root_expected)
            if desk_root_expected not in term_ors:
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/shapes/platform.ttl",
                        "fleet:StreamTerminalShape missing sh:or forbidding root terminalPath '/' when terminalDesktop is present",
                    )
                )
        # (b) omitted default bound: not required [field] -> maxTotalSessions >= min_total
        elif (
            isinstance(if_block.get("not"), dict)
            and len(if_block["not"].get("required", [])) == 1
            and if_block["not"]["required"][0] in field_to_prop
            and isinstance(then_block.get("properties", {}).get("maxTotalSessions", {}).get("minimum"), int)
        ):
            fname = if_block["not"]["required"][0]
            min_total = then_block["properties"]["maxTotalSessions"]["minimum"]
            exp = frozenset(
                {
                    frozenset({("prop", field_to_prop[fname], "minCount", 1)}),
                    frozenset({("prop", FLEET.terminalMaxTotalSessions, "minInclusive", min_total)}),
                }
            )
            expected_term_ors.add(exp)
            if exp not in term_ors:
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/shapes/platform.ttl",
                        f"fleet:StreamTerminalShape missing default session-bound sh:or for omitted {fname} -> maxTotalSessions >= {min_total}",
                    )
                )
        # (c) threshold bound: required [field] with minimum k -> maxTotalSessions >= k
        elif (
            len(if_block.get("required", [])) == 1
            and if_block["required"][0] in field_to_prop
            and isinstance(if_block.get("properties", {}).get(if_block["required"][0], {}).get("minimum"), int)
            and isinstance(then_block.get("properties", {}).get("maxTotalSessions", {}).get("minimum"), int)
        ):
            fname = if_block["required"][0]
            k = if_block["properties"][fname]["minimum"]
            min_total = then_block["properties"]["maxTotalSessions"]["minimum"]
            exp = frozenset(
                {
                    frozenset({("prop", field_to_prop[fname], "maxInclusive", k - 1)}),
                    frozenset({("prop", FLEET.terminalMaxTotalSessions, "minInclusive", min_total)}),
                }
            )
            expected_term_ors.add(exp)
            if exp not in term_ors:
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/shapes/platform.ttl",
                        f"fleet:StreamTerminalShape missing session-bound sh:or for {fname} >= {k} -> maxTotalSessions >= {min_total}",
                    )
                )
        else:
            findings.append(
                OntologyFinding(
                    "ONT_SCHEMA_PARITY_MISMATCH",
                    "schemas/stream.schema.json",
                    f"unrecognized streamTerminal.allOf[{idx}] cross-field clause has no ontology parity handler",
                )
            )
    if term_ors != expected_term_ors:
        findings.append(
            OntologyFinding(
                "ONT_SCHEMA_PARITY_MISMATCH",
                "ontology/shapes/platform.ttl",
                f"fleet:StreamTerminalShape sh:or rule count ({len(term_ors)}) does not match exact expected allOf set ({len(expected_term_ors)})",
            )
        )

    # 3. DesktopWorkVolumeShape cross-field sh:xone derived from streamTerminalDesktopWorkVolume.allOf (exact set).
    wv_xones = _node_shape_logic_sets(shapes_graph, FLEET.DesktopWorkVolume, SH.xone)
    wv_allof = work_volume_def.get("allOf", [])
    has_ephemeral_no_size = any(
        c.get("if", {}).get("properties", {}).get("mode", {}).get("const") == "ephemeral"
        and "size" in c.get("then", {}).get("not", {}).get("required", [])
        for c in wv_allof
    )
    has_persistent_req_size = any(
        c.get("if", {}).get("properties", {}).get("mode", {}).get("const") == "persistent-per-user"
        and "size" in c.get("then", {}).get("required", [])
        for c in wv_allof
    )
    if len(wv_allof) != 2 or not (has_ephemeral_no_size and has_persistent_req_size):
        findings.append(
            OntologyFinding(
                "ONT_SCHEMA_PARITY_MISMATCH",
                "schemas/stream.schema.json",
                "unexpected streamTerminalDesktopWorkVolume.allOf structure for ontology parity",
            )
        )
    else:
        wv_expected = frozenset(
            {
                frozenset(
                    {
                        ("prop", FLEET.workVolumeMode, "hasValue", ("iri", FLEET["DesktopWorkVolumeMode-ephemeral"])),
                        ("prop", FLEET.workVolumeSize, "maxCount", 0),
                    }
                ),
                frozenset(
                    {
                        ("prop", FLEET.workVolumeMode, "hasValue", ("iri", FLEET["DesktopWorkVolumeMode-persistent-per-user"])),
                        ("prop", FLEET.workVolumeSize, "minCount", 1),
                    }
                ),
            }
        )
        if wv_xones != {wv_expected}:
            findings.append(
                OntologyFinding(
                    "ONT_SCHEMA_PARITY_MISMATCH",
                    "ontology/shapes/platform.ttl",
                    "fleet:DesktopWorkVolumeShape sh:xone must match exact ephemeral/no-size vs persistent-per-user/required-size pairing",
                )
            )


def check_schema_parity(
    root: Path,
    platform_graph: Graph,
    shapes_graph: Graph,
) -> list[OntologyFinding]:
    findings: list[OntologyFinding] = []
    try:
        inst_schema = _load_json(root / "schemas" / "installation.schema.json")
        stream_schema = _load_json(root / "schemas" / "stream.schema.json")
        adapter_schema = _load_json(root / "schemas" / "adapter.schema.json")

        stream_props = stream_schema["properties"]["stream"]["properties"]
        stream_defs = stream_schema["$defs"]
        terminal_def = stream_defs["streamTerminal"]
        desktop_def = stream_defs["streamTerminalDesktop"]
        desktop_props = desktop_def["properties"]
        work_volume_def = stream_defs["streamTerminalDesktopWorkVolume"]
        work_volume_props = work_volume_def["properties"]
        push_broker_def = stream_defs["pushBrokerProfile"]
        k8s_label_map_def = stream_defs["k8sLabelMap"]
        adapter_props = adapter_schema["properties"]["adapter"]["properties"]
        usage_props = inst_schema["properties"]["installation"]["properties"]["core"]["properties"]["usageKinds"][
            "properties"
        ]

        schema_usage_units = {
            key: usage_props[key]["properties"]["unit"]["const"]
            for key in ("cpu", "memory", "storage", "ownNode")
        }

        expected_schemes: list[tuple[str, URIRef, URIRef, URIRef, set[str]]] = [
            (
                "stream.lifecycle",
                FLEET.Stream,
                FLEET.StreamLifecycle,
                FLEET.streamLifecycle,
                set(stream_props["lifecycle"]["enum"]),
            ),
            (
                "stream.access",
                FLEET.Stream,
                FLEET.StreamAccess,
                FLEET.streamAccess,
                set(stream_props["access"]["enum"]),
            ),
            (
                "stream.pool",
                FLEET.Stream,
                FLEET.StreamPool,
                FLEET.streamPool,
                set(stream_props["pool"]["enum"]),
            ),
            (
                "stream.runtime",
                FLEET.Stream,
                FLEET.StreamRuntime,
                FLEET.streamRuntime,
                set(stream_props["runtime"]["enum"]),
            ),
            (
                "stream.terminal.desktop.codexMode",
                FLEET.StreamDesktop,
                FLEET.DesktopCodexMode,
                FLEET.desktopCodexMode,
                set(desktop_props["codexMode"]["enum"]),
            ),
            (
                "stream.terminal.desktop.storageMode",
                FLEET.StreamDesktop,
                FLEET.DesktopStorageMode,
                FLEET.desktopStorageMode,
                set(desktop_props["storageMode"]["enum"]),
            ),
            (
                "stream.terminal.desktop.routingJudge",
                FLEET.StreamDesktop,
                FLEET.DesktopRoutingJudge,
                FLEET.desktopRoutingJudge,
                set(desktop_props["routingJudge"]["enum"]),
            ),
            (
                "stream.terminal.desktop.workVolume.mode",
                FLEET.DesktopWorkVolume,
                FLEET.DesktopWorkVolumeMode,
                FLEET.workVolumeMode,
                set(work_volume_props["mode"]["enum"]),
            ),
            (
                "adapter.lifecycle",
                FLEET.BindingAdapter,
                FLEET.BindingAdapterLifecycle,
                FLEET.adapterLifecycle,
                set(adapter_props["lifecycle"]["enum"]),
            ),
            (
                "adapter.kind",
                FLEET.BindingAdapter,
                FLEET.BindingAdapterKind,
                FLEET.adapterKind,
                set(adapter_props["kind"]["enum"]),
            ),
            (
                "core.usageKinds.*.unit",
                FLEET.UsageKind,
                FLEET.UsageUnit,
                FLEET.usageUnit,
                set(schema_usage_units.values()),
            ),
        ]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return [
            OntologyFinding(
                "ONT_SCHEMA_INVALID",
                "schemas/",
                f"failed to load required JSON schema definitions for ontology parity: {exc}",
            )
        ]

    for label, target_cls, scheme_iri, prop_iri, expected in expected_schemes:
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
        sh_in_items = _property_shape_in_list(shapes_graph, target_cls, prop_iri)
        if sh_in_items is None or len(sh_in_items) != len(set(sh_in_items)) or set(sh_in_items) != set(in_scheme):
            findings.append(
                OntologyFinding(
                    "ONT_SCHEMA_PARITY_MISMATCH",
                    "ontology/shapes/platform.ttl",
                    f"property shape `{prop_iri}` on `{target_cls}` sh:in {[str(x) for x in (sh_in_items or [])]} != canonical `{scheme_iri}` IRIs {[str(x) for x in in_scheme]}",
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

    # Verify required Tier-2 SHACL NodeShapes exist, target every core platform class, are closed,
    # and bind at least one sh:property constraint (blocking hollow NodeShapes).
    valid_targeted_classes: set[URIRef] = set()
    for shape in shapes_graph.subjects(RDF.type, SH.NodeShape):
        is_closed = any(isinstance(v, Literal) and v.toPython() is True for v in shapes_graph.objects(shape, SH.closed))
        has_property = any(True for _ in shapes_graph.objects(shape, SH.property))
        if not is_closed or not has_property:
            continue
        for tc in shapes_graph.objects(shape, SH.targetClass):
            if isinstance(tc, URIRef):
                valid_targeted_classes.add(tc)
    for target_cls in REQUIRED_NODE_SHAPE_TARGETS:
        if target_cls not in valid_targeted_classes:
            findings.append(
                OntologyFinding(
                    "ONT_SHAPE_MISSING",
                    "ontology/shapes/platform.ttl",
                    f"missing required closed sh:NodeShape with sh:property and sh:targetClass `{target_cls}`",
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

    # Verify Tier-3 compatibility marks exist with exact RDF property types and exact rdfs:range sets.
    for mark, (expected_type, expected_range) in REQUIRED_TIER3_MARKS.items():
        iri = FLEET[mark]
        actual_types = set(platform_graph.objects(iri, RDF.type))
        if actual_types != {expected_type}:
            findings.append(
                OntologyFinding(
                    "ONT_TIER3_MARK_MISSING",
                    "ontology/platform.ttl",
                    f"Tier-3 compatibility predicate `{iri}` rdf:type set {[str(x) for x in sorted(actual_types, key=str)]} != [{expected_type}]",
                )
            )
        expected_ranges = {expected_range} if expected_range is not None else set()
        actual_ranges = set(platform_graph.objects(iri, RDFS.range))
        if actual_ranges != expected_ranges:
            findings.append(
                OntologyFinding(
                    "ONT_TIER3_MARK_MISSING",
                    "ontology/platform.ttl",
                    f"Tier-3 compatibility predicate `{iri}` rdfs:range set {[str(x) for x in sorted(actual_ranges, key=str)]} != {[str(x) for x in sorted(expected_ranges, key=str)]}",
                )
            )

    # Verify all five platform authority actions use canonical IRIs and preserve exact
    # Risk Class 2 / non-reversible / "unbekannt" semantics.
    actions = sorted(platform_graph.subjects(RDF.type, FLEET.PlatformAction), key=str)
    declared_actions: list[str] = []
    for act in actions:
        name_lit = platform_graph.value(act, FLEET.actionName)
        risk_lit = platform_graph.value(act, FLEET.actionRiskClass)
        rev_lit = platform_graph.value(act, FLEET.actionReversible)
        obj_lit = platform_graph.value(act, FLEET.actionObjectKind)
        if isinstance(name_lit, Literal):
            name_str = str(name_lit)
            declared_actions.append(name_str)
            if act != FLEET[name_str]:
                findings.append(
                    OntologyFinding(
                        "ONT_PLATFORM_ACTIONS_MISMATCH",
                        "ontology/platform.ttl",
                        f"PlatformAction `{act}` must use canonical IRI `{FLEET[name_str]}`",
                    )
                )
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

    # Verify exact sh:ignoredProperties on every closed required NodeShape, and verify the
    # trailing-newline regex guard on EVERY Tier-2 sh:NodeShape (except frozen DatensatzVerweisShape).
    for target_cls in REQUIRED_NODE_SHAPE_TARGETS:
        expected_ignored = frozenset({RDF.type}) if target_cls == FLEET.DatensatzVerweis else STANDARD_IGNORED_PROPERTIES
        for node_shape in _closed_node_shapes(shapes_graph, target_cls):
            ign_head = shapes_graph.value(node_shape, SH.ignoredProperties)
            actual_ignored = frozenset(Collection(shapes_graph, ign_head)) if ign_head is not None else frozenset()
            if actual_ignored != expected_ignored:
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/shapes/platform.ttl",
                        f"closed NodeShape `{node_shape}` sh:ignoredProperties {sorted(str(x) for x in actual_ignored)} != {sorted(str(x) for x in expected_ignored)}",
                    )
                )
    for node_shape in sorted(shapes_graph.subjects(RDF.type, SH.NodeShape), key=str):
        if node_shape == FLEET.DatensatzVerweisShape:
            continue
        for prop_shape in shapes_graph.objects(node_shape, SH.property):
            pat = _literal_value(shapes_graph, prop_shape, SH.pattern)
            if isinstance(pat, str) and pat.endswith("$") and NEWLINE_GUARD_PATTERN not in _not_patterns(shapes_graph, prop_shape):
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/shapes/platform.ttl",
                        f"property shape `{shapes_graph.value(prop_shape, SH.path)}` on `{node_shape}` with `$`-anchored sh:pattern must include pure sh:not [ sh:pattern {NEWLINE_GUARD_PATTERN!r} ]",
                    )
                )

    # Verify 1-to-1 structural, field-name, requiredness, bound, default, const, negative-pattern,
    # single-parent inversePath, and cross-field parity for WS-UX-3a (`StreamTerminal`),
    # WS-UX-4a (`StreamDesktop`, `DesktopWorkVolume`), and WS-NC-5 (`PushBrokerProfile`,
    # `PushBrokerCallerLabel`, plus Stream extension links).
    try:
        stream_obj_schema = stream_schema["properties"]["stream"]
        stream_required = set(stream_obj_schema.get("required", []))

        _check_object_schema_parity(
            "stream.terminal",
            FLEET.StreamTerminal,
            stream_schema,
            terminal_def,
            platform_graph,
            shapes_graph,
            findings,
            object_ranges={"desktop": FLEET.StreamDesktop},
        )
        _check_object_schema_parity(
            "stream.terminal.desktop",
            FLEET.StreamDesktop,
            stream_schema,
            desktop_def,
            platform_graph,
            shapes_graph,
            findings,
            object_ranges={
                "codexMode": FLEET.DesktopCodexMode,
                "storageMode": FLEET.DesktopStorageMode,
                "routingJudge": FLEET.DesktopRoutingJudge,
                "workVolume": FLEET.DesktopWorkVolume,
            },
        )
        _check_object_schema_parity(
            "stream.terminal.desktop.workVolume",
            FLEET.DesktopWorkVolume,
            stream_schema,
            work_volume_def,
            platform_graph,
            shapes_graph,
            findings,
            object_ranges={"mode": FLEET.DesktopWorkVolumeMode},
        )
        _check_object_schema_parity(
            "stream.pushBroker",
            FLEET.PushBrokerProfile,
            stream_schema,
            push_broker_def,
            platform_graph,
            shapes_graph,
            findings,
            object_ranges={"allowedCallerPodSelector": FLEET.PushBrokerCallerLabel},
            map_fields=frozenset({"allowedCallerPodSelector"}),
        )

        # Stream-level extension linkage parity (`terminal`, `pushBroker`, `isolatedConfirmationOrigin`, `modelTokensPerDay`).
        stream_prop_shapes = _direct_property_shapes(shapes_graph, FLEET.Stream)
        if set(stream_prop_shapes.keys()) != EXPECTED_STREAM_SHAPE_PATHS:
            findings.append(
                OntologyFinding(
                    "ONT_SCHEMA_PARITY_MISMATCH",
                    "ontology/shapes/platform.ttl",
                    f"fleet:StreamShape paths {sorted(str(x) for x in stream_prop_shapes)} != expected {sorted(str(x) for x in EXPECTED_STREAM_SHAPE_PATHS)}",
                )
            )
        for field_name, prop_iri, expected_cls in (
            ("terminal", FLEET.streamTerminal, FLEET.StreamTerminal),
            ("pushBroker", FLEET.streamPushBroker, FLEET.PushBrokerProfile),
            ("isolatedConfirmationOrigin", FLEET.streamIsolatedConfirmationOrigin, None),
            ("modelTokensPerDay", FLEET.streamModelTokensPerDay, None),
        ):
            if field_name not in stream_props:
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "schemas/stream.schema.json",
                        f"missing expected stream.{field_name} property in schemas/stream.schema.json",
                    )
                )
                continue
            felds = [str(lit) for lit in platform_graph.objects(prop_iri, FLEET.feld)]
            if (prop_iri, RDFS.domain, FLEET.Stream) not in platform_graph or felds != [field_name]:
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/platform.ttl",
                        f"`{prop_iri}` must declare rdfs:domain fleet:Stream and fleet:feld {field_name!r}",
                    )
                )
            ps = stream_prop_shapes.get(prop_iri)
            if ps is None:
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/shapes/platform.ttl",
                        f"fleet:StreamShape missing sh:property for `{prop_iri}` (`stream.{field_name}`)",
                    )
                )
                continue
            expected_min = 1 if field_name in stream_required else None
            if _literal_value(shapes_graph, ps, SH.minCount) != expected_min:
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/shapes/platform.ttl",
                        f"fleet:StreamShape property `{prop_iri}` sh:minCount {_literal_value(shapes_graph, ps, SH.minCount)!r} != expected {expected_min!r}",
                    )
                )
            if _literal_value(shapes_graph, ps, SH.maxCount) != 1:
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/shapes/platform.ttl",
                        f"fleet:StreamShape property `{prop_iri}` must enforce sh:maxCount 1",
                    )
                )
            if expected_cls is not None:
                if shapes_graph.value(ps, SH.nodeKind) != SH.IRI or shapes_graph.value(ps, SH["class"]) != expected_cls:
                    findings.append(
                        OntologyFinding(
                            "ONT_SCHEMA_PARITY_MISMATCH",
                            "ontology/shapes/platform.ttl",
                            f"fleet:StreamShape property `{prop_iri}` must enforce sh:nodeKind sh:IRI and sh:class `{expected_cls}`",
                        )
                    )
            else:
                expected_xsd = SCHEMA_TYPE_TO_XSD.get(stream_props[field_name].get("type"))
                if expected_xsd is not None and shapes_graph.value(ps, SH.datatype) != expected_xsd:
                    findings.append(
                        OntologyFinding(
                            "ONT_SCHEMA_PARITY_MISMATCH",
                            "ontology/shapes/platform.ttl",
                            f"fleet:StreamShape property `{prop_iri}` sh:datatype {shapes_graph.value(ps, SH.datatype)!r} != {expected_xsd}",
                        )
                    )
            if field_name == "modelTokensPerDay":
                mt_schema = stream_props[field_name]
                if _literal_value(shapes_graph, ps, SH.minInclusive) != mt_schema["minimum"] or _literal_value(
                    shapes_graph, ps, SH.maxInclusive
                ) != mt_schema["maximum"]:
                    findings.append(
                        OntologyFinding(
                            "ONT_SCHEMA_PARITY_MISMATCH",
                            "ontology/shapes/platform.ttl",
                            f"fleet:StreamShape property `{prop_iri}` integer bounds drifted from stream.modelTokensPerDay",
                        )
                    )

        # PushBrokerCallerLabel parity against k8sLabelMap + allowedCallerPodSelector reserved-key ban.
        label_shapes = _direct_property_shapes(shapes_graph, FLEET.PushBrokerCallerLabel)
        if set(label_shapes.keys()) != {FLEET.callerLabelKey, FLEET.callerLabelValue}:
            findings.append(
                OntologyFinding(
                    "ONT_SCHEMA_PARITY_MISMATCH",
                    "ontology/shapes/platform.ttl",
                    f"fleet:PushBrokerCallerLabelShape paths {sorted(str(x) for x in label_shapes)} != exact callerLabelKey/callerLabelValue",
                )
            )
        key_ps = label_shapes.get(FLEET.callerLabelKey)
        val_ps = label_shapes.get(FLEET.callerLabelValue)
        pat_props = k8s_label_map_def["patternProperties"]
        if len(pat_props) != 1:
            raise ValueError("expected exactly 1 patternProperties entry in $defs.k8sLabelMap")
        (key_pattern, val_def) = next(iter(pat_props.items()))
        reserved_key_pat = push_broker_def["properties"]["allowedCallerPodSelector"]["propertyNames"]["not"]["pattern"]
        if (
            key_ps is None
            or _literal_value(shapes_graph, key_ps, SH.minCount) != 1
            or _literal_value(shapes_graph, key_ps, SH.maxCount) != 1
            or shapes_graph.value(key_ps, SH.datatype) != XSD.string
            or _literal_value(shapes_graph, key_ps, SH.minLength) != 1
            or _literal_value(shapes_graph, key_ps, SH.maxLength) != k8s_label_map_def["propertyNames"]["maxLength"]
            or _literal_value(shapes_graph, key_ps, SH.pattern) != key_pattern
            or reserved_key_pat not in _not_patterns(shapes_graph, key_ps)
        ):
            findings.append(
                OntologyFinding(
                    "ONT_SCHEMA_PARITY_MISMATCH",
                    "ontology/shapes/platform.ttl",
                    "fleet:PushBrokerCallerLabelShape callerLabelKey drifted from k8sLabelMap cardinality, bounds, or reserved-key ban",
                )
            )
        if (
            val_ps is None
            or _literal_value(shapes_graph, val_ps, SH.minCount) != 1
            or _literal_value(shapes_graph, val_ps, SH.maxCount) != 1
            or shapes_graph.value(val_ps, SH.datatype) != XSD.string
            or _literal_value(shapes_graph, val_ps, SH.maxLength) != val_def["maxLength"]
            or _literal_value(shapes_graph, val_ps, SH.pattern) != val_def["pattern"]
        ):
            findings.append(
                OntologyFinding(
                    "ONT_SCHEMA_PARITY_MISMATCH",
                    "ontology/shapes/platform.ttl",
                    "fleet:PushBrokerCallerLabelShape callerLabelValue drifted from k8sLabelMap cardinality or value constraints",
                )
            )

        # Single-parent ownership parity (`sh:inversePath`, minCount 1, maxCount 1, sh:class) on sub-objects.
        for child_cls, parent_pred, parent_cls in (
            (FLEET.StreamTerminal, FLEET.streamTerminal, FLEET.Stream),
            (FLEET.StreamDesktop, FLEET.terminalDesktop, FLEET.StreamTerminal),
            (FLEET.DesktopWorkVolume, FLEET.desktopWorkVolume, FLEET.StreamDesktop),
            (FLEET.PushBrokerProfile, FLEET.streamPushBroker, FLEET.Stream),
            (FLEET.PushBrokerCallerLabel, FLEET.pushBrokerAllowedCallerPodSelector, FLEET.PushBrokerProfile),
        ):
            inv_shapes = _inverse_property_shapes(shapes_graph, child_cls)
            inv_ps = inv_shapes.get(parent_pred)
            if (
                inv_ps is None
                or _literal_value(shapes_graph, inv_ps, SH.minCount) != 1
                or _literal_value(shapes_graph, inv_ps, SH.maxCount) != 1
                or shapes_graph.value(inv_ps, SH["class"]) != parent_cls
            ):
                findings.append(
                    OntologyFinding(
                        "ONT_SCHEMA_PARITY_MISMATCH",
                        "ontology/shapes/platform.ttl",
                        f"closed NodeShape for `{child_cls}` must enforce single-parent sh:inversePath `{parent_pred}` with sh:minCount 1, sh:maxCount 1, sh:class `{parent_cls}`",
                    )
                )

        # Cross-field sh:or / sh:xone parity against stream.schema.json + SPEC.md section 8.7.
        _check_cross_field_shape_parity(
            stream_obj_schema,
            terminal_def,
            work_volume_def,
            shapes_graph,
            findings,
        )
    except (ValueError, KeyError, TypeError) as exc:
        findings.append(
            OntologyFinding(
                "ONT_SCHEMA_INVALID",
                "schemas/stream.schema.json",
                f"failed to inspect stream schema extension definitions for ontology parity: {exc}",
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

    # Tier 3 must never declare subjects in Tier-1 (`k:`) or Tier-2 (`fleet:`) namespaces,
    # and any Tier-1 (`k:`) reference in Tier 3 must resolve to a defined term in Tier 1.
    tier1_defined = _collect_tier1_defined_terms(tier1)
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

    for _, p, o in tier3:
        for role, term in (("predicate", p), ("object", o)):
            if isinstance(term, URIRef) and str(term).startswith(K_NS) and term not in tier1_defined:
                findings.append(
                    OntologyFinding(
                        "ONT_TIER1_REF_UNKNOWN",
                        tier3_label,
                        f"Tier-3 {role} references unknown Tier-1 kernel term `{term}`",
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
        for s, p, _ in tier4:
            if p in TIER4_FORBIDDEN_SHAPE_PREDICATES:
                findings.append(
                    OntologyFinding(
                        "ONT_TIER4_SCHEMA_DECLARATION",
                        f"{tier3_label}:tier4",
                        f"Tier-4 instance data must not use SHACL shape predicate `{p}` on `{s}`",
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

    # 1. Shared SHACL profile conformance (pinned Tier 1, per-file Tier 2, and merged Tier 2).
    if tier1_graph is not None:
        for msg in _run_shacl(profile, tier1_graph, data_half=False):
            findings.append(OntologyFinding("ONT_SHACL_PROFILE", "fixtures/kernel-contract/kernel.ttl", msg))
    merged_tier2 = Graph()
    for rel, _, g in tier2_files:
        for msg in _run_shacl(profile, g, data_half=False):
            findings.append(OntologyFinding("ONT_SHACL_PROFILE", rel, msg))
        merged_tier2 += g
    seen_profile_msgs = {f.message for f in findings if f.code == "ONT_SHACL_PROFILE"}
    for msg in _run_shacl(profile, merged_tier2, data_half=False):
        if msg not in seen_profile_msgs:
            findings.append(OntologyFinding("ONT_SHACL_PROFILE", "ontology/ (merged)", msg))

    if tier1_graph is not None:
        t1_subjects = {str(s) for s in tier1_graph.subjects() if isinstance(s, URIRef)}
        t2_subjects = {str(s) for s in merged_tier2.subjects() if isinstance(s, URIRef)}
        if t1_subjects & t2_subjects:
            findings.append(
                OntologyFinding(
                    "ONT_TIER_OVERLAP",
                    "ontology/ (merged)",
                    f"Tier-1 and Tier-2 overlap on IRIs: {sorted(t1_subjects & t2_subjects)}",
                )
            )

    # 2. Tier-2 data conforms to Tier-2 SHACL shapes.
    if not any(f.code == "ONT_SHACL_PROFILE" for f in findings):
        for msg in _run_shacl(merged_tier2, merged_tier2, data_half=True):
            findings.append(OntologyFinding("ONT_SHACL_DATA", "ontology/ (merged)", msg))

    # 3. Disjoint-tier boundary guards and W7 universality across ALL discovered Tier-2 files.
    findings.extend(check_tier2_boundaries(root, tier2_files, tier1_graph))

    # 4. 1-to-1 schema-to-ontology parity, sh:in closure, required shapes, and platform actions
    # across ALL discovered Tier-2 files.
    findings.extend(check_schema_parity(root, merged_tier2, merged_tier2))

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
