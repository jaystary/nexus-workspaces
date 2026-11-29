# Feature: WS-ONT-1, WS-UX-3a, WS-UX-4a, WS-NC-5
"""Offline positive and fail-closed negative tests for the Tier-2 Platform Ontology contract."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "ontology") not in sys.path:
    sys.path.insert(0, str(ROOT / "ontology"))

import validate as ont  # noqa: E402


def _copy_repo_slice(dest: Path) -> Path:
    """Copies the exact minimal files needed by ontology/validate.py into a temporary root."""
    shutil.copytree(ROOT / "ontology", dest / "ontology", ignore=shutil.ignore_patterns("__pycache__", "tests"))
    shutil.copytree(ROOT / "schemas", dest / "schemas", ignore=shutil.ignore_patterns("__pycache__", "tests"))
    shutil.copytree(ROOT / "fixtures", dest / "fixtures")
    return dest


def _load_core_graphs():
    profile = ont.Graph().parse(ROOT / "ontology" / "shacl-profile.ttl", format="turtle")
    tier1 = ont.Graph().parse(ROOT / "fixtures" / "kernel-contract" / "kernel.ttl", format="turtle")
    tier2 = ont.Graph().parse(ROOT / "ontology" / "platform.ttl", format="turtle")
    tier2.parse(ROOT / "ontology" / "shapes" / "platform.ttl", format="turtle")
    return profile, tier1, tier2


class Tier2OntologyContractTests(unittest.TestCase):
    def test_repository_tier2_ontology_passes_all_checks(self) -> None:
        findings = ont.validate_repository(ROOT)
        self.assertEqual(findings, [], "\n".join(f.format() for f in findings))

    def test_planted_tier1_k_redeclaration_and_unknown_ref_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-ont-k-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            platform = root / "ontology" / "platform.ttl"
            platform.write_text(
                platform.read_text(encoding="utf-8")
                + "\n@prefix k: <https://nexus.example.org/kernel#> .\n"
                + "k:FakeRedeclared a owl:Class .\n",
                encoding="utf-8",
            )
            codes = {f.code for f in ont.validate_repository(root)}
            self.assertIn("ONT_TIER1_REDECLARATION", codes)

        with tempfile.TemporaryDirectory(prefix="ws-ont-kref-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            shapes = root / "ontology" / "shapes" / "platform.ttl"
            shapes.write_text(
                "@prefix k: <https://nexus.example.org/kernel#> .\n"
                + shapes.read_text(encoding="utf-8")
                + "\nfleet:BadKernelRefShape a sh:NodeShape ; sh:targetClass fleet:Factory ; sh:node k:NonexistentShape .\n",
                encoding="utf-8",
            )
            codes = {f.code for f in ont.validate_repository(root)}
            self.assertIn("ONT_TIER1_REF_UNKNOWN", codes)

    def test_planted_cell_camelcase_and_retired_concepts_fail_closed(self) -> None:
        for forbidden_term in (
            "fleet:Cell",
            "fleet:CellPlacement",
            "fleet:cellTemplate",
            "fleet:kostenSnapshotCell",
            "fleet:ProjectSpace",
            "fleet:RunState",
            "fleet:RUN_STATE",
        ):
            with self.subTest(term=forbidden_term):
                with tempfile.TemporaryDirectory(prefix="ws-ont-cell-") as tmp:
                    root = _copy_repo_slice(Path(tmp))
                    platform = root / "ontology" / "platform.ttl"
                    platform.write_text(
                        platform.read_text(encoding="utf-8") + f"\n{forbidden_term} a owl:Class .\n",
                        encoding="utf-8",
                    )
                    codes = {f.code for f in ont.validate_repository(root)}
                    self.assertIn("ONT_FORBIDDEN_CONCEPT", codes)

    def test_planted_tier3_foreign_namespace_evil_iri_and_concrete_instance_fail_closed(self) -> None:
        # 1. Explicit ex: subject.
        with tempfile.TemporaryDirectory(prefix="ws-ont-ex-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            platform = root / "ontology" / "platform.ttl"
            platform.write_text(
                platform.read_text(encoding="utf-8")
                + "\n@prefix ex: <https://fabrik.example.org/ontologie/referenz#> .\n"
                + "ex:LeakedDomainClass a owl:Class .\n",
                encoding="utf-8",
            )
            self.assertIn("ONT_TIER3_DOMAIN_TERM", {f.code for f in ont.validate_repository(root)})

        # 2. Prefix-spoofed ontology IRI (`plattform-evil#Foo`).
        with tempfile.TemporaryDirectory(prefix="ws-ont-evil-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            platform = root / "ontology" / "platform.ttl"
            platform.write_text(
                platform.read_text(encoding="utf-8")
                + "\n<https://fabrik.example.org/ontologie/plattform-evil#Foo> a owl:Class .\n",
                encoding="utf-8",
            )
            self.assertIn("ONT_TIER3_DOMAIN_TERM", {f.code for f in ont.validate_repository(root)})

        # 3. Foreign enterprise object reference (`rdfs:range alt:Foo`).
        with tempfile.TemporaryDirectory(prefix="ws-ont-foreign-obj-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            platform = root / "ontology" / "platform.ttl"
            platform.write_text(
                platform.read_text(encoding="utf-8")
                + "\n@prefix alt: <https://second-enterprise.example.org/ontology/core#> .\n"
                + "fleet:leakedProp a owl:ObjectProperty ; rdfs:range alt:Foo .\n",
                encoding="utf-8",
            )
            self.assertIn("ONT_TIER3_DOMAIN_TERM", {f.code for f in ont.validate_repository(root)})

        # 4. Concrete Tier-4 instance planted inside Tier-2 platform.ttl.
        with tempfile.TemporaryDirectory(prefix="ws-ont-inst-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            platform = root / "ontology" / "platform.ttl"
            platform.write_text(
                platform.read_text(encoding="utf-8")
                + '\nfleet:secret-factory a fleet:Factory ; fleet:factoryName "alpha" .\n',
                encoding="utf-8",
            )
            self.assertIn("ONT_TIER2_CONCRETE_INSTANCE", {f.code for f in ont.validate_repository(root)})

    def test_empty_shapes_and_extra_ttl_file_fail_closed(self) -> None:
        # 1. Emptying ontology/shapes/platform.ttl must fail closed.
        with tempfile.TemporaryDirectory(prefix="ws-ont-empty-shapes-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            (root / "ontology" / "shapes" / "platform.ttl").write_text("", encoding="utf-8")
            codes = {f.code for f in ont.validate_repository(root)}
            self.assertIn("ONT_SHAPE_MISSING", codes)

        # 2. Extra *.ttl file under ontology/ is discovered and validated.
        with tempfile.TemporaryDirectory(prefix="ws-ont-extra-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            (root / "ontology" / "extra.ttl").write_text(
                "@prefix fleet: <https://fabrik.example.org/ontologie/fleet#> .\n"
                "@prefix owl: <http://www.w3.org/2002/07/owl#> .\n"
                "fleet:Cell a owl:Class .\n",
                encoding="utf-8",
            )
            codes = {f.code for f in ont.validate_repository(root)}
            self.assertIn("ONT_FORBIDDEN_CONCEPT", codes)

    def test_planted_w7_installation_name_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-ont-w7-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            fixture_names = [
                line.strip()
                for line in (root / "fixtures" / "standalone" / "names.txt").read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]
            self.assertTrue(fixture_names)
            leaked_name = fixture_names[0]
            platform = root / "ontology" / "platform.ttl"
            platform.write_text(
                platform.read_text(encoding="utf-8")
                + f'\nfleet:Factory rdfs:comment "Leaked installation {leaked_name}"@en .\n',
                encoding="utf-8",
            )
            self.assertIn("ONT_W7_FORBIDDEN_NAME", {f.code for f in ont.validate_repository(root)})

        # CamelCase IRI (e.g. fleet:MeridianFactory) and snake_case IRI (e.g. fleet:harbor_ops) must also fail closed.
        with tempfile.TemporaryDirectory(prefix="ws-ont-w7-camel-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            standalone_names = [
                line.strip()
                for line in (root / "fixtures" / "standalone" / "names.txt").read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.strip().startswith("#") and "-" not in line
            ]
            suedlicht_hyphen = [
                line.strip()
                for line in (root / "fixtures" / "suedlicht" / "names.txt").read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.strip().startswith("#") and "-" in line
            ]
            self.assertTrue(standalone_names and suedlicht_hyphen)
            camel_iri = f"fleet:{standalone_names[0].capitalize()}Factory"
            snake_iri = f"fleet:{suedlicht_hyphen[0].replace('-', '_')}"
            for iri in (camel_iri, snake_iri):
                with self.subTest(iri=iri):
                    sub_root = _copy_repo_slice(Path(tmp) / iri.replace(":", "_"))
                    plat = sub_root / "ontology" / "platform.ttl"
                    plat.write_text(plat.read_text(encoding="utf-8") + f"\n{iri} a owl:Class .\n", encoding="utf-8")
                    self.assertIn("ONT_W7_FORBIDDEN_NAME", {f.code for f in ont.validate_repository(sub_root)})

    def test_planted_usage_unit_enum_duplicate_and_mark_range_mismatch_fail_closed(self) -> None:
        # 1. UsageUnit notation mismatch.
        with tempfile.TemporaryDirectory(prefix="ws-ont-unit-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            platform = root / "ontology" / "platform.ttl"
            text = platform.read_text(encoding="utf-8")
            mutated = text.replace('skos:notation "mcpu-s"', 'skos:notation "cpu-ms"', 1)
            self.assertNotEqual(text, mutated)
            platform.write_text(mutated, encoding="utf-8")
            self.assertIn("ONT_SCHEMA_PARITY_MISMATCH", {f.code for f in ont.validate_repository(root)})

        # 2. Schema adds enum value without updating ontology.
        with tempfile.TemporaryDirectory(prefix="ws-ont-enum-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            stream_schema_path = root / "schemas" / "stream.schema.json"
            schema = json.loads(stream_schema_path.read_text(encoding="utf-8"))
            schema["properties"]["stream"]["properties"]["lifecycle"]["enum"].append("archived")
            stream_schema_path.write_text(json.dumps(schema), encoding="utf-8")
            self.assertIn("ONT_SCHEMA_PARITY_MISMATCH", {f.code for f in ont.validate_repository(root)})

        # 3. Duplicate concept sharing skos:notation "active" breaks 1-to-1 bijection.
        with tempfile.TemporaryDirectory(prefix="ws-ont-dup-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            platform = root / "ontology" / "platform.ttl"
            platform.write_text(
                platform.read_text(encoding="utf-8")
                + '\nfleet:StreamLifecycle-active-dup a fleet:StreamLifecycle ; skos:inScheme fleet:StreamLifecycle ; skos:notation "active" .\n',
                encoding="utf-8",
            )
            self.assertIn("ONT_SCHEMA_PARITY_MISMATCH", {f.code for f in ont.validate_repository(root)})

        # 4. Dropping rdfs:range on Tier-3 mark fleet:einstufung fails closed.
        with tempfile.TemporaryDirectory(prefix="ws-ont-mark-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            platform = root / "ontology" / "platform.ttl"
            text = platform.read_text(encoding="utf-8")
            mutated = text.replace("rdfs:range fleet:Einstufung ;", "", 1)
            self.assertNotEqual(text, mutated)
            platform.write_text(mutated, encoding="utf-8")
            self.assertIn("ONT_TIER3_MARK_MISSING", {f.code for f in ont.validate_repository(root)})

    def test_planted_out_of_profile_shacl_and_implicit_class_targets_fail_closed(self) -> None:
        # (e1) Out-of-profile SHACL term (`sh:and`).
        with tempfile.TemporaryDirectory(prefix="ws-ont-shacl-term-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            shapes = root / "ontology" / "shapes" / "platform.ttl"
            shapes.write_text(
                shapes.read_text(encoding="utf-8")
                + "\nfleet:BadTermShape a sh:NodeShape ; sh:targetClass fleet:Factory ; sh:and ( fleet:FactoryShape ) .\n",
                encoding="utf-8",
            )
            self.assertIn("ONT_SHACL_PROFILE", {f.code for f in ont.validate_repository(root)})

        # (e2) Implicit class target (`a sh:NodeShape, owl:Class`).
        with tempfile.TemporaryDirectory(prefix="ws-ont-shacl-implicit-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            shapes = root / "ontology" / "shapes" / "platform.ttl"
            shapes.write_text(
                "@prefix owl: <http://www.w3.org/2002/07/owl#> .\n"
                + shapes.read_text(encoding="utf-8")
                + "\nfleet:ImplicitTargetShape a sh:NodeShape, owl:Class .\n",
                encoding="utf-8",
            )
            self.assertIn("ONT_SHACL_PROFILE", {f.code for f in ont.validate_repository(root)})

        # (e3) Class carrying sh:targetClass without a sh:NodeShape (SF1).
        with tempfile.TemporaryDirectory(prefix="ws-ont-shacl-tc-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            shapes = root / "ontology" / "shapes" / "platform.ttl"
            shapes.write_text(
                "@prefix owl: <http://www.w3.org/2002/07/owl#> .\n"
                + shapes.read_text(encoding="utf-8")
                + "\nfleet:SneakyTargetClass a owl:Class ; sh:targetClass fleet:Factory .\n",
                encoding="utf-8",
            )
            self.assertIn("ONT_SHACL_PROFILE", {f.code for f in ont.validate_repository(root)})

    def test_cross_tier_composition_enforces_tier1_tier2_and_tier4_guards(self) -> None:
        profile, tier1, tier2 = _load_core_graphs()

        # 1. Tier-3 redeclaring a Tier-2 term fails closed.
        bad_tier3 = ont.SYNTHETIC_TIER3_ENTERPRISE_A + "\nfleet:Stream a owl:Class .\n"
        codes = {
            f.code
            for f in ont.validate_cross_tier_composition(
                profile, tier1, tier2, bad_tier3, tier3_label="bad-tier3", tier3_namespace=ont.EX_NS
            )
        }
        self.assertIn("ONT_TIER3_REDECLARATION", codes)

        # 2. Tier-1 k:Reference shape is enforced in cross-tier composition (M3).
        bad_kref = ont.SYNTHETIC_TIER3_ENTERPRISE_A.replace(
            '"sha256:0000000000000000000000000000000000000000000000000000000000000001"',
            '"agr-001"',
            1,
        )
        codes = {
            f.code
            for f in ont.validate_cross_tier_composition(
                profile, tier1, tier2, bad_kref, tier3_label="bad-kref", tier3_namespace=ont.EX_NS
            )
        }
        self.assertIn("ONT_SHACL_DATA", codes)

        # 3. Frozen DatensatzVerweisShape rejects blank name or missing digest (M1).
        bad_dv = ont.SYNTHETIC_TIER4_INSTANCES.replace('fleet:decideName "rec-001"', 'fleet:decideName " "', 1)
        codes = {
            f.code
            for f in ont.validate_cross_tier_composition(
                profile,
                tier1,
                tier2,
                ont.SYNTHETIC_TIER3_ENTERPRISE_A,
                tier3_label="bad-dv-name",
                tier3_namespace=ont.EX_NS,
                tier4_ttl=bad_dv,
            )
        }
        self.assertIn("ONT_SHACL_DATA", codes)

        missing_digest = ont.SYNTHETIC_TIER4_INSTANCES.replace(
            '    fleet:decideRevision "rev-1" ;\n'
            '    fleet:decideDigest "sha256:0000000000000000000000000000000000000000000000000000000000000001" .',
            '    fleet:decideRevision "rev-1" .',
            1,
        )
        codes = {
            f.code
            for f in ont.validate_cross_tier_composition(
                profile,
                tier1,
                tier2,
                ont.SYNTHETIC_TIER3_ENTERPRISE_A,
                tier3_label="missing-dv-digest",
                tier3_namespace=ont.EX_NS,
                tier4_ttl=missing_digest,
            )
        }
        self.assertIn("ONT_SHACL_DATA", codes)

        # 4. Non-canonical typed lifecycle IRI fails closed via sh:in (M4).
        bad_lifecycle = (
            ont.SYNTHETIC_TIER4_INSTANCES.replace(
                "fleet:streamLifecycle fleet:StreamLifecycle-active",
                "fleet:streamLifecycle inst:fake-lifecycle",
                1,
            )
            + "\ninst:fake-lifecycle a fleet:StreamLifecycle .\n"
        )
        codes = {
            f.code
            for f in ont.validate_cross_tier_composition(
                profile,
                tier1,
                tier2,
                ont.SYNTHETIC_TIER3_ENTERPRISE_A,
                tier3_label="bad-lifecycle",
                tier3_namespace=ont.EX_NS,
                tier4_ttl=bad_lifecycle,
            )
        }
        self.assertIn("ONT_SHACL_DATA", codes)

        # 5. Tier-4 declaring schema classes or fleet: subjects fails closed (M6).
        bad_t4_schema = ont.SYNTHETIC_TIER4_INSTANCES + "\ninst:IllegalClass a <http://www.w3.org/2002/07/owl#Class> .\n"
        codes = {
            f.code
            for f in ont.validate_cross_tier_composition(
                profile,
                tier1,
                tier2,
                ont.SYNTHETIC_TIER3_ENTERPRISE_A,
                tier3_label="bad-t4-schema",
                tier3_namespace=ont.EX_NS,
                tier4_ttl=bad_t4_schema,
            )
        }
        self.assertIn("ONT_TIER4_SCHEMA_DECLARATION", codes)

        # 6. Malformed Tier-4 Turtle returns structured ONT_TURTLE_SYNTAX finding (SF4).
        codes = {
            f.code
            for f in ont.validate_cross_tier_composition(
                profile,
                tier1,
                tier2,
                ont.SYNTHETIC_TIER3_ENTERPRISE_A,
                tier3_label="bad-t4-syntax",
                tier3_namespace=ont.EX_NS,
                tier4_ttl="not valid turtle :::",
            )
        }
        self.assertIn("ONT_TURTLE_SYNTAX", codes)

        # 7. Disjoint second enterprise namespace composes cleanly.
        findings = ont.validate_cross_tier_composition(
            profile,
            tier1,
            tier2,
            ont.SYNTHETIC_TIER3_ENTERPRISE_B,
            tier3_label="second-enterprise",
            tier3_namespace="https://second-enterprise.example.org/ontology/core#",
            tier4_ttl=ont.SYNTHETIC_TIER4_INSTANCES,
        )
        self.assertEqual(findings, [], "\n".join(f.format() for f in findings))

    def test_malformed_kernel_pin_returns_structured_finding(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-ont-badpin-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            (root / "fixtures" / "kernel-contract" / "kernel-pin.json").write_text("{broken", encoding="utf-8")
            codes = {f.code for f in ont.validate_repository(root)}
            self.assertIn("ONT_TIER1_PIN_INVALID", codes)

    def test_round3_frozen_datensatzverweis_parity_shapes_and_tier_hardening(self) -> None:
        profile, tier1, tier2 = _load_core_graphs()

        # 1. Frozen DatensatzVerweisShape rejects trailing LF on decideName/decideRevision/decideDigest
        #    and rejects unexpected rdfs:label (M1).
        for label, bad_t4 in (
            (
                "trailing-lf-name",
                ont.SYNTHETIC_TIER4_INSTANCES.replace('fleet:decideName "rec-001"', 'fleet:decideName "rec-001\\n"', 1),
            ),
            (
                "trailing-lf-rev",
                ont.SYNTHETIC_TIER4_INSTANCES.replace('fleet:decideRevision "rev-1"', 'fleet:decideRevision "rev-1\\n"', 1),
            ),
            (
                "trailing-lf-digest",
                ont.SYNTHETIC_TIER4_INSTANCES.replace(
                    '"sha256:0000000000000000000000000000000000000000000000000000000000000001"',
                    '"sha256:0000000000000000000000000000000000000000000000000000000000000001\\n"',
                    1,
                ),
            ),
            (
                "unexpected-rdfs-label",
                "@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n"
                + ont.SYNTHETIC_TIER4_INSTANCES
                + '\ninst:rec-ref-1 rdfs:label "unexpected"@en .\n',
            ),
        ):
            with self.subTest(case=label):
                codes = {
                    f.code
                    for f in ont.validate_cross_tier_composition(
                        profile,
                        tier1,
                        tier2,
                        ont.SYNTHETIC_TIER3_ENTERPRISE_A,
                        tier3_label=label,
                        tier3_namespace=ont.EX_NS,
                        tier4_ttl=bad_t4,
                    )
                }
                self.assertIn("ONT_SHACL_DATA", codes)

        # 2. Tier-3 unknown k:* object reference fails closed while k:run member path is recognized (M4).
        self.assertIn(ont.URIRef(ont.K_NS + "run"), ont._collect_tier1_defined_terms(tier1))
        bad_t3_kref = ont.SYNTHETIC_TIER3_ENTERPRISE_A.replace("sh:node k:Reference ;", "sh:node k:NonexistentShape ;", 1)
        codes = {
            f.code
            for f in ont.validate_cross_tier_composition(
                profile,
                tier1,
                tier2,
                bad_t3_kref,
                tier3_label="bad-t3-kref",
                tier3_namespace=ont.EX_NS,
            )
        }
        self.assertIn("ONT_TIER1_REF_UNKNOWN", codes)

        # 3. Tier-4 implicit shape predicate without `a sh:NodeShape` fails closed (M5).
        bad_t4_implicit_shape = (
            "@prefix sh: <http://www.w3.org/ns/shacl#> .\n"
            + ont.SYNTHETIC_TIER4_INSTANCES
            + "\ninst:SneakyShape sh:targetClass fleet:Factory .\n"
        )
        codes = {
            f.code
            for f in ont.validate_cross_tier_composition(
                profile,
                tier1,
                tier2,
                ont.SYNTHETIC_TIER3_ENTERPRISE_A,
                tier3_label="bad-t4-implicit-shape",
                tier3_namespace=ont.EX_NS,
                tier4_ttl=bad_t4_implicit_shape,
            )
        }
        self.assertIn("ONT_TIER4_SCHEMA_DECLARATION", codes)

        # 4. Extra *.ttl smuggling StreamAccess individual fails schema parity across merged_tier2 (M3).
        with tempfile.TemporaryDirectory(prefix="ws-ont-extra-parity-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            (root / "ontology" / "extra.ttl").write_text(
                "@prefix fleet: <https://fabrik.example.org/ontologie/fleet#> .\n"
                "@prefix skos: <http://www.w3.org/2004/02/skos/core#> .\n"
                'fleet:StreamAccess-smuggled a fleet:StreamAccess ; skos:inScheme fleet:StreamAccess ; skos:notation "smuggled" .\n',
                encoding="utf-8",
            )
            self.assertIn("ONT_SCHEMA_PARITY_MISMATCH", {f.code for f in ont.validate_repository(root)})

        # 5. Detached blank-node sh:in bypass and hollow FactoryShape fail closed (M3).
        with tempfile.TemporaryDirectory(prefix="ws-ont-hollow-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            shapes = root / "ontology" / "shapes" / "platform.ttl"
            text = shapes.read_text(encoding="utf-8")
            hollow = text.replace(
                "fleet:FactoryShape a sh:NodeShape ;\n"
                "    sh:targetClass fleet:Factory ;\n"
                "    sh:closed true ;",
                "fleet:FactoryShape a sh:NodeShape ;\n"
                "    sh:targetClass fleet:Factory ;",
                1,
            )
            self.assertNotEqual(text, hollow)
            shapes.write_text(hollow, encoding="utf-8")
            self.assertIn("ONT_SHAPE_MISSING", {f.code for f in ont.validate_repository(root)})

        with tempfile.TemporaryDirectory(prefix="ws-ont-detached-in-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            shapes = root / "ontology" / "shapes" / "platform.ttl"
            text = shapes.read_text(encoding="utf-8")
            in_block = (
                "        sh:in (\n"
                "            fleet:StreamAccess-gitops\n"
                "            fleet:StreamAccess-admin\n"
                "        ) ;\n"
            )
            self.assertIn(in_block, text)
            mutated = (
                text.replace(in_block, "", 1)
                + "\n[ sh:path fleet:streamAccess ; sh:in ( fleet:StreamAccess-gitops fleet:StreamAccess-admin ) ] .\n"
            )
            shapes.write_text(mutated, encoding="utf-8")
            self.assertIn("ONT_SCHEMA_PARITY_MISMATCH", {f.code for f in ont.validate_repository(root)})

        # 6. Non-canonical PlatformAction IRI fails closed (M3).
        with tempfile.TemporaryDirectory(prefix="ws-ont-act-iri-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            plat = root / "ontology" / "platform.ttl"
            text = plat.read_text(encoding="utf-8")
            mutated = text.replace("fleet:StartCapability a fleet:PlatformAction ;", "fleet:AliasStartCapability a fleet:PlatformAction ;", 1)
            self.assertNotEqual(text, mutated)
            plat.write_text(mutated, encoding="utf-8")
            self.assertIn("ONT_PLATFORM_ACTIONS_MISMATCH", {f.code for f in ont.validate_repository(root)})

        # 7. Missing canonical owl:Ontology IRI, concrete subclass instance, extra mark range, and invalid JSON schema fail closed (M5, SF2, SF3).
        with tempfile.TemporaryDirectory(prefix="ws-ont-ont-iri-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            plat = root / "ontology" / "platform.ttl"
            mutated = plat.read_text(encoding="utf-8").replace(
                "<https://fabrik.example.org/ontologie/plattform> a owl:Ontology ;",
                "fleet:AnotherOntology a owl:Ontology ;",
                1,
            )
            plat.write_text(mutated, encoding="utf-8")
            self.assertIn("ONT_TIER2_ONTOLOGY_MISSING", {f.code for f in ont.validate_repository(root)})

        with tempfile.TemporaryDirectory(prefix="ws-ont-subcls-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            plat = root / "ontology" / "platform.ttl"
            plat.write_text(
                plat.read_text(encoding="utf-8")
                + '\nfleet:CustomFactory a owl:Class ; rdfs:subClassOf fleet:Factory .\n'
                + 'fleet:custom-factory-1 a fleet:CustomFactory ; fleet:factoryName "alpha" .\n',
                encoding="utf-8",
            )
            self.assertIn("ONT_TIER2_CONCRETE_INSTANCE", {f.code for f in ont.validate_repository(root)})

        with tempfile.TemporaryDirectory(prefix="ws-ont-extra-range-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            plat = root / "ontology" / "platform.ttl"
            plat.write_text(
                plat.read_text(encoding="utf-8") + "\nfleet:einstufung rdfs:range fleet:Factory .\n",
                encoding="utf-8",
            )
            self.assertIn("ONT_TIER3_MARK_MISSING", {f.code for f in ont.validate_repository(root)})

        with tempfile.TemporaryDirectory(prefix="ws-ont-bad-schema-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            (root / "schemas" / "stream.schema.json").write_text("{broken", encoding="utf-8")
            self.assertIn("ONT_SCHEMA_INVALID", {f.code for f in ont.validate_repository(root)})

    def _assert_shacl_fails_on(
        self,
        profile: ont.Graph,
        tier1: ont.Graph,
        tier2: ont.Graph,
        t4_ttl: str,
        expected_focus_local: str,
        label: str,
    ) -> None:
        findings = ont.validate_cross_tier_composition(
            profile,
            tier1,
            tier2,
            ont.SYNTHETIC_TIER3_ENTERPRISE_A,
            tier3_label=label,
            tier3_namespace=ont.EX_NS,
            tier4_ttl=t4_ttl,
        )
        codes = {f.code for f in findings}
        self.assertEqual(codes, {"ONT_SHACL_DATA"}, f"{label}: unexpected findings {[f.format() for f in findings]}")
        expected_prefix = f"https://installation.example.org/tier4#{expected_focus_local}: "
        self.assertTrue(
            any(f.message.startswith(expected_prefix) for f in findings),
            f"{label}: expected SHACL violation on {expected_prefix!r}, got {[f.message for f in findings]}",
        )

    def test_tier1_pin_refreshed_to_nexus_v2_4b87c62_and_fail_closed(self) -> None:
        profile, tier1, tier2 = _load_core_graphs()
        kernel_ttl_path = ROOT / "fixtures" / "kernel-contract" / "kernel.ttl"
        pin = json.loads((ROOT / "fixtures" / "kernel-contract" / "kernel-pin.json").read_text(encoding="utf-8"))
        vocab = pin["vocabulary"]
        self.assertEqual(vocab["commit"], "4b87c62d24df44d2def8cdbe96811c3697bd18d3")
        self.assertEqual(vocab["short_commit"], "4b87c62")
        self.assertEqual(len(kernel_ttl_path.read_text(encoding="utf-8").splitlines()), 1558)

        # Verify newly synced nexus_v2@4b87c62 Tier-1 shapes and member paths are present.
        tier1_terms = ont._collect_tier1_defined_terms(tier1)
        for local in (
            "EpochVector",
            "EpocheGesiegeltV1",
            "HoldDisposition",
            "HoldEroeffnetV6",
            "HoldReRatifiziertV1",
            "WebAuthnCredentialV1",
            "WebAuthnVerwendetV1",
            "LaufBegonnenV2",
            "stockOnly",
        ):
            self.assertIn(ont.URIRef(ont.K_NS + local), tier1_terms)

        # 1. 1-byte tamper in vendored kernel.ttl fails closed with ONT_TIER1_SHA_MISMATCH.
        with tempfile.TemporaryDirectory(prefix="ws-ont-t1-sha-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            ttl = root / "fixtures" / "kernel-contract" / "kernel.ttl"
            ttl.write_text(ttl.read_text(encoding="utf-8") + "\n", encoding="utf-8")
            self.assertIn("ONT_TIER1_SHA_MISMATCH", {f.code for f in ont.validate_repository(root)})

        # 2. Invalid vocabulary.commit / short_commit / pinned source_path / vendored_path fail closed (L5).
        for label, mutator in (
            ("bad-commit", lambda v: v.__setitem__("commit", "not-a-sha")),
            ("mismatched-short", lambda v: v.__setitem__("short_commit", "deadbeef")),
            ("drifted-source-path", lambda v: v.__setitem__("source_path", "kernel/vocabulary/other.ttl")),
            ("drifted-vendored-path", lambda v: v.__setitem__("vendored_path", "fixtures/kernel-contract/other.ttl")),
            ("escaping-path", lambda v: v.__setitem__("vendored_path", "../outside.ttl")),
        ):
            with self.subTest(pin_case=label):
                with tempfile.TemporaryDirectory(prefix="ws-ont-t1-pin-") as tmp:
                    root = _copy_repo_slice(Path(tmp))
                    pin_path = root / "fixtures" / "kernel-contract" / "kernel-pin.json"
                    doc = json.loads(pin_path.read_text(encoding="utf-8"))
                    mutator(doc["vocabulary"])
                    pin_path.write_text(json.dumps(doc), encoding="utf-8")
                    self.assertIn("ONT_TIER1_PIN_INVALID", {f.code for f in ont.validate_repository(root)})

        # 3. Redeclaring newly synced Tier-1 shapes in Tier 2 fails closed.
        for term in ("k:EpochVector", "k:HoldDisposition"):
            with self.subTest(redeclared=term):
                with tempfile.TemporaryDirectory(prefix="ws-ont-t1-redecl-") as tmp:
                    root = _copy_repo_slice(Path(tmp))
                    plat = root / "ontology" / "platform.ttl"
                    plat.write_text(
                        plat.read_text(encoding="utf-8")
                        + f"\n@prefix k: <https://nexus.example.org/kernel#> .\n{term} a owl:Class .\n",
                        encoding="utf-8",
                    )
                    codes = {f.code for f in ont.validate_repository(root)}
                    self.assertIn("ONT_TIER1_REDECLARATION", codes)
                    self.assertIn("ONT_TIER_OVERLAP", codes)

        # 4. Tier-3 invalid HoldDisposition value is rejected by Tier-1 k:HoldDisposition shape.
        bad_disp = ont.SYNTHETIC_TIER3_ENTERPRISE_A.replace('"CONFIRM_WITNESS"', '"UNKNOWN_DISPOSITION"', 1)
        findings = ont.validate_cross_tier_composition(
            profile,
            tier1,
            tier2,
            bad_disp,
            tier3_label="bad-k-hold-disposition",
            tier3_namespace=ont.EX_NS,
        )
        self.assertEqual({f.code for f in findings}, {"ONT_SHACL_DATA"})
        self.assertTrue(any(f.message.startswith(f"{ont.EX_NS}agreement-001: ") for f in findings))

        # 5. Multiline literal containing a `#`-prefixed W7 name still fails closed via RDF literal scan (L7).
        with tempfile.TemporaryDirectory(prefix="ws-ont-w7-multiline-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            leaked_name = [
                line.strip()
                for line in (root / "fixtures" / "standalone" / "names.txt").read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.strip().startswith("#")
            ][0]
            plat = root / "ontology" / "platform.ttl"
            plat.write_text(
                plat.read_text(encoding="utf-8")
                + f'\nfleet:Factory rdfs:comment """multiline ok\n# {leaked_name}\n"""@en .\n',
                encoding="utf-8",
            )
            self.assertIn("ONT_W7_FORBIDDEN_NAME", {f.code for f in ont.validate_repository(root)})

    def test_new_tier2_classes_concrete_instances_and_hollow_shapes_fail_closed(self) -> None:
        # 1. Planting concrete instances of any new Tier-2 class inside platform.ttl fails closed.
        for cls_name, inst_ttl in (
            (
                "StreamTerminal",
                'fleet:secret-term a fleet:StreamTerminal ; fleet:terminalNamespace "wb" ; fleet:terminalService "tb" ; fleet:terminalPort 7681 ; fleet:terminalRole "dev" .\n',
            ),
            (
                "StreamDesktop",
                "fleet:secret-desk a fleet:StreamDesktop ; fleet:desktopEnabled true .\n",
            ),
            (
                "DesktopWorkVolume",
                "fleet:secret-wv a fleet:DesktopWorkVolume ; fleet:workVolumeMode fleet:DesktopWorkVolumeMode-ephemeral .\n",
            ),
            (
                "PushBrokerProfile",
                'fleet:secret-pb a fleet:PushBrokerProfile ; fleet:pushBrokerZeroEgress true ; fleet:pushBrokerIngressPort 8080 ; fleet:pushBrokerAllowedCallerNamespace "gw" ; fleet:pushBrokerAllowedCallerSpiffeId "spiffe://example.org/adapter/doc" .\n',
            ),
            (
                "PushBrokerCallerLabel",
                'fleet:secret-lbl a fleet:PushBrokerCallerLabel ; fleet:callerLabelKey "app" ; fleet:callerLabelValue "doc" .\n',
            ),
        ):
            with self.subTest(concrete_class=cls_name):
                with tempfile.TemporaryDirectory(prefix="ws-ont-new-inst-") as tmp:
                    root = _copy_repo_slice(Path(tmp))
                    plat = root / "ontology" / "platform.ttl"
                    plat.write_text(plat.read_text(encoding="utf-8") + "\n" + inst_ttl, encoding="utf-8")
                    self.assertIn("ONT_TIER2_CONCRETE_INSTANCE", {f.code for f in ont.validate_repository(root)})

        # 2. Removing sh:closed true on any new NodeShape fails closed with ONT_SHAPE_MISSING.
        for shape_header in (
            "fleet:StreamTerminalShape a sh:NodeShape ;\n    sh:targetClass fleet:StreamTerminal ;\n    sh:closed true ;",
            "fleet:StreamDesktopShape a sh:NodeShape ;\n    sh:targetClass fleet:StreamDesktop ;\n    sh:closed true ;",
            "fleet:DesktopWorkVolumeShape a sh:NodeShape ;\n    sh:targetClass fleet:DesktopWorkVolume ;\n    sh:closed true ;",
            "fleet:PushBrokerProfileShape a sh:NodeShape ;\n    sh:targetClass fleet:PushBrokerProfile ;\n    sh:closed true ;",
            "fleet:PushBrokerCallerLabelShape a sh:NodeShape ;\n    sh:targetClass fleet:PushBrokerCallerLabel ;\n    sh:closed true ;",
        ):
            with self.subTest(hollow_shape=shape_header.split()[0]):
                with tempfile.TemporaryDirectory(prefix="ws-ont-new-hollow-") as tmp:
                    root = _copy_repo_slice(Path(tmp))
                    shapes = root / "ontology" / "shapes" / "platform.ttl"
                    text = shapes.read_text(encoding="utf-8")
                    mutated = text.replace(shape_header, shape_header.replace("\n    sh:closed true ;", ""), 1)
                    self.assertNotEqual(text, mutated)
                    shapes.write_text(mutated, encoding="utf-8")
                    self.assertIn("ONT_SHAPE_MISSING", {f.code for f in ont.validate_repository(root)})

    def test_stream_extension_schema_parity_drift_fails_closed(self) -> None:
        _, _, tier2 = _load_core_graphs()

        # 1. Schema mutations in schemas/stream.schema.json caught by check_schema_parity.
        for label, mutator in (
            (
                "codexMode-enum",
                lambda s: s["$defs"]["streamTerminalDesktop"]["properties"]["codexMode"]["enum"].append("remote"),
            ),
            (
                "storageMode-enum",
                lambda s: s["$defs"]["streamTerminalDesktop"]["properties"]["storageMode"]["enum"].append("disk"),
            ),
            (
                "routingJudge-enum",
                lambda s: s["$defs"]["streamTerminalDesktop"]["properties"]["routingJudge"]["enum"].append("local-llm"),
            ),
            (
                "workVolume-mode-enum",
                lambda s: s["$defs"]["streamTerminalDesktopWorkVolume"]["properties"]["mode"]["enum"].append("shared"),
            ),
            (
                "terminal-extra-field",
                lambda s: s["$defs"]["streamTerminal"]["properties"].__setitem__("extraFlag", {"type": "boolean"}),
            ),
            (
                "desktop-extra-field",
                lambda s: s["$defs"]["streamTerminalDesktop"]["properties"].__setitem__("extraOpt", {"type": "boolean"}),
            ),
            (
                "workVolume-extra-field",
                lambda s: s["$defs"]["streamTerminalDesktopWorkVolume"]["properties"].__setitem__("extraClass", {"type": "string"}),
            ),
            (
                "pushBroker-extra-field",
                lambda s: s["$defs"]["pushBrokerProfile"]["properties"].__setitem__("extraMode", {"type": "string"}),
            ),
            (
                "terminal-maxSessionsPerUser-bound",
                lambda s: s["$defs"]["streamTerminal"]["properties"]["maxSessionsPerUser"].__setitem__("maximum", 12),
            ),
            (
                "terminal-roles-maxItems",
                lambda s: s["$defs"]["streamTerminal"]["properties"]["roles"].__setitem__("maxItems", 64),
            ),
            (
                "terminal-allowNativeAttach-default",
                lambda s: s["$defs"]["streamTerminal"]["properties"]["allowNativeAttach"].__setitem__("default", False),
            ),
            (
                "terminal-cockpitSplitPane-default",
                lambda s: s["$defs"]["streamTerminal"]["properties"]["cockpitSplitPane"].__setitem__("default", False),
            ),
            (
                "desktop-codexMode-default",
                lambda s: s["$defs"]["streamTerminalDesktop"]["properties"]["codexMode"].__setitem__("default", "tab"),
            ),
            (
                "desktop-routingJudge-default",
                lambda s: s["$defs"]["streamTerminalDesktop"]["properties"]["routingJudge"].__setitem__("default", "gateway-systemone"),
            ),
            (
                "pushBroker-zeroEgress-const",
                lambda s: s["$defs"]["pushBrokerProfile"]["properties"]["zeroEgress"].__setitem__("const", False),
            ),
            (
                "pushBroker-spiffe-maxItems",
                lambda s: s["$defs"]["pushBrokerProfile"]["properties"]["allowedCallerSpiffeIds"].__setitem__("maxItems", 32),
            ),
            (
                "pushBroker-reserved-label-ban",
                lambda s: s["$defs"]["pushBrokerProfile"]["properties"]["allowedCallerPodSelector"]["propertyNames"]["not"].__setitem__("pattern", "^io\\.kubernetes\\."),
            ),
            (
                "stream-modelTokensPerDay-bound",
                lambda s: s["properties"]["stream"]["properties"]["modelTokensPerDay"].__setitem__("maximum", 1000),
            ),
            (
                "stream-modelTokensPerDay-optional",
                lambda s: s["properties"]["stream"]["required"].remove("modelTokensPerDay"),
            ),
            (
                "terminal-unrecognized-allOf-clause",
                lambda s: s["$defs"]["streamTerminal"]["allOf"].append({"if": {"required": ["path"]}, "then": {"required": ["port"]}}),
            ),
        ):
            with self.subTest(drift=label):
                with tempfile.TemporaryDirectory(prefix="ws-ont-drift-") as tmp:
                    root = _copy_repo_slice(Path(tmp))
                    schema_path = root / "schemas" / "stream.schema.json"
                    doc = json.loads(schema_path.read_text(encoding="utf-8"))
                    mutator(doc)
                    schema_path.write_text(json.dumps(doc), encoding="utf-8")
                    self.assertIn("ONT_SCHEMA_PARITY_MISMATCH", {f.code for f in ont.check_schema_parity(root, tier2, tier2)})

        # 2. Bidirectional shape mutations in ontology/shapes/platform.ttl caught by validate_repository (H1, M1, M2, L4).
        shape_mutations = [
            (
                "extra-path-widening-terminal",
                "    sh:property [\n        sh:path fleet:terminalNamespace ;",
                "    sh:property [ sh:path fleet:factoryName ; sh:datatype xsd:string ] ;\n    sh:property [\n        sh:path fleet:terminalNamespace ;",
            ),
            (
                "widened-ignoredProperties",
                "fleet:StreamTerminalShape a sh:NodeShape ;\n    sh:targetClass fleet:StreamTerminal ;\n    sh:closed true ;\n    sh:ignoredProperties ( rdf:type rdfs:label rdfs:comment skos:definition ) ;",
                "fleet:StreamTerminalShape a sh:NodeShape ;\n    sh:targetClass fleet:StreamTerminal ;\n    sh:closed true ;\n    sh:ignoredProperties ( rdf:type rdfs:label rdfs:comment skos:definition fleet:factoryName ) ;",
            ),
            (
                "dropped-datatype-allowNativeAttach",
                "    sh:property [\n        sh:path fleet:terminalAllowNativeAttach ;\n        sh:maxCount 1 ;\n        sh:datatype xsd:boolean ;\n        sh:defaultValue true ;\n    ] ;",
                "    sh:property [\n        sh:path fleet:terminalAllowNativeAttach ;\n        sh:maxCount 1 ;\n        sh:defaultValue true ;\n    ] ;",
            ),
            (
                "dropped-modelTokensPerDay-minCount",
                "    sh:property [\n        sh:path fleet:streamModelTokensPerDay ;\n        sh:minCount 1 ;\n        sh:maxCount 1 ;",
                "    sh:property [\n        sh:path fleet:streamModelTokensPerDay ;\n        sh:maxCount 1 ;",
            ),
            (
                "dropped-newline-guard",
                '        sh:pattern "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$" ;\n        sh:not [ sh:pattern "[\\\\r\\\\n]" ] ;\n        sh:not [ sh:pattern "^kube-system$" ] ;',
                '        sh:pattern "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$" ;\n        sh:not [ sh:pattern "^kube-system$" ] ;',
            ),
            (
                "dropped-w26-or",
                "    # W26: stream.terminal and stream.pushBroker are mutually exclusive.\n    sh:or (\n        [ sh:property [ sh:path fleet:streamTerminal ; sh:maxCount 0 ] ]\n        [ sh:property [ sh:path fleet:streamPushBroker ; sh:maxCount 0 ] ]\n    ) ;",
                "",
            ),
            (
                "dropped-w5-or",
                "    # W5: stream.isolatedConfirmationOrigin: true forbids stream.terminal.\n    sh:or (\n        [ sh:property [ sh:path fleet:streamTerminal ; sh:maxCount 0 ] ]\n        [\n            sh:not [\n                sh:property [\n                    sh:path fleet:streamIsolatedConfirmationOrigin ;\n                    sh:hasValue true ;\n                ] ;\n            ] ;\n        ]\n    ) ;",
                "",
            ),
            (
                "dropped-pushbroker-or",
                "    # W26 / SPEC.md section 8.7: stream.pushBroker requires runtime: sandboxed,\n    # usesKernel: false, modelTokensPerDay: 0, and forbids isolatedConfirmationOrigin: true.\n    sh:or (\n        [ sh:property [ sh:path fleet:streamPushBroker ; sh:maxCount 0 ] ]\n        [\n            sh:property [\n                sh:path fleet:streamRuntime ;\n                sh:hasValue fleet:StreamRuntime-sandboxed ;\n            ] ;\n            sh:property [\n                sh:path fleet:streamUsesKernel ;\n                sh:hasValue false ;\n            ] ;\n            sh:property [\n                sh:path fleet:streamModelTokensPerDay ;\n                sh:minCount 1 ;\n                sh:hasValue 0 ;\n            ] ;\n            sh:not [\n                sh:property [\n                    sh:path fleet:streamIsolatedConfirmationOrigin ;\n                    sh:hasValue true ;\n                ] ;\n            ] ;\n        ]\n    ) .",
                "    sh:closed true .",
            ),
            (
                "dropped-desktop-root-or",
                '    # WS-UX-4a: declaring stream.terminal.desktop forbids root terminal.path "/".\n    sh:or (\n        [ sh:property [ sh:path fleet:terminalDesktop ; sh:maxCount 0 ] ]\n        [\n            sh:not [\n                sh:property [\n                    sh:path fleet:terminalPath ;\n                    sh:minCount 1 ;\n                    sh:pattern "^/$" ;\n                ] ;\n            ] ;\n        ]\n    ) ;',
                "",
            ),
            (
                "dropped-session-bound-k7",
                "    sh:or (\n        [ sh:property [ sh:path fleet:terminalMaxSessionsPerUser ; sh:maxInclusive 6 ] ]\n        [ sh:property [ sh:path fleet:terminalMaxTotalSessions ; sh:minInclusive 7 ] ]\n    ) ;",
                "",
            ),
            (
                "dropped-work-volume-xone",
                "    # WS-UX-4a: ephemeral forbids size; persistent-per-user requires size (1Gi..100Gi).\n    sh:xone (\n        [\n            sh:property [\n                sh:path fleet:workVolumeMode ;\n                sh:hasValue fleet:DesktopWorkVolumeMode-ephemeral ;\n            ] ;\n            sh:property [\n                sh:path fleet:workVolumeSize ;\n                sh:maxCount 0 ;\n            ] ;\n        ]\n        [\n            sh:property [\n                sh:path fleet:workVolumeMode ;\n                sh:hasValue fleet:DesktopWorkVolumeMode-persistent-per-user ;\n            ] ;\n            sh:property [\n                sh:path fleet:workVolumeSize ;\n                sh:minCount 1 ;\n            ] ;\n        ]\n    ) .",
                "    sh:closed true .",
            ),
            (
                "dropped-inversePath-callerLabel",
                "    sh:property [\n        sh:path [ sh:inversePath fleet:pushBrokerAllowedCallerPodSelector ] ;\n        sh:minCount 1 ;\n        sh:maxCount 1 ;\n        sh:class fleet:PushBrokerProfile ;\n    ] ;",
                "",
            ),
            (
                "dropped-inversePath-terminal",
                "    sh:property [\n        sh:path [ sh:inversePath fleet:streamTerminal ] ;\n        sh:minCount 1 ;\n        sh:maxCount 1 ;\n        sh:class fleet:Stream ;\n    ] ;",
                "",
            ),
            (
                "dropped-inversePath-desktop",
                "    sh:property [\n        sh:path [ sh:inversePath fleet:terminalDesktop ] ;\n        sh:minCount 1 ;\n        sh:maxCount 1 ;\n        sh:class fleet:StreamTerminal ;\n    ] ;",
                "",
            ),
            (
                "dropped-inversePath-workVolume",
                "    sh:property [\n        sh:path [ sh:inversePath fleet:desktopWorkVolume ] ;\n        sh:minCount 1 ;\n        sh:maxCount 1 ;\n        sh:class fleet:StreamDesktop ;\n    ] ;",
                "",
            ),
            (
                "dropped-inversePath-pushBroker",
                "    sh:property [\n        sh:path [ sh:inversePath fleet:streamPushBroker ] ;\n        sh:minCount 1 ;\n        sh:maxCount 1 ;\n        sh:class fleet:Stream ;\n    ] ;",
                "",
            ),
            (
                "dropped-nodeKind-terminalDesktop",
                "    sh:property [\n        sh:path fleet:terminalDesktop ;\n        sh:maxCount 1 ;\n        sh:nodeKind sh:IRI ;\n        sh:class fleet:StreamDesktop ;\n    ] ;",
                "    sh:property [\n        sh:path fleet:terminalDesktop ;\n        sh:maxCount 1 ;\n        sh:class fleet:StreamDesktop ;\n    ] ;",
            ),
            (
                "reverted-ban-to-hasValue",
                '        sh:not [ sh:pattern "^kube-system$" ] ;',
                '        sh:not [ sh:hasValue "kube-system" ] ;',
            ),
            (
                "neutralized-newline-guard-extra-pred",
                '        sh:not [ sh:pattern "[\\\\r\\\\n]" ] ;\n        sh:not [ sh:pattern "^kube-system$" ] ;',
                '        sh:not [ sh:pattern "[\\\\r\\\\n]" ; sh:minLength 99 ] ;\n        sh:not [ sh:pattern "^kube-system$" ] ;',
            ),
            (
                "extra-path-on-streamShape",
                "    sh:property [\n        sh:path fleet:streamTerminal ;",
                "    sh:property [ sh:path fleet:factoryName ; sh:datatype xsd:string ] ;\n    sh:property [\n        sh:path fleet:streamTerminal ;",
            ),
            (
                "extra-or-on-streamShape",
                "    # W26: stream.terminal and stream.pushBroker are mutually exclusive.",
                "    sh:or ( [ sh:property [ sh:path fleet:streamName ; sh:minCount 1 ] ] [ sh:property [ sh:path fleet:streamName ; sh:maxCount 1 ] ] ) ;\n    # W26: stream.terminal and stream.pushBroker are mutually exclusive.",
            ),
            (
                "dropped-default-per-user-or",
                "    sh:or (\n        [ sh:property [ sh:path fleet:terminalMaxSessionsPerUser ; sh:minCount 1 ] ]\n        [ sh:property [ sh:path fleet:terminalMaxTotalSessions ; sh:minInclusive 4 ] ]\n    ) ;",
                "",
            ),
            (
                "dropped-default-warm-pool-or",
                "    sh:or (\n        [ sh:property [ sh:path fleet:terminalWarmPoolSize ; sh:minCount 1 ] ]\n        [ sh:property [ sh:path fleet:terminalMaxTotalSessions ; sh:minInclusive 3 ] ]\n    ) ;",
                "",
            ),
            (
                "dropped-label-key-minCount",
                "    sh:property [\n        sh:path fleet:callerLabelKey ;\n        sh:minCount 1 ;\n        sh:maxCount 1 ;",
                "    sh:property [\n        sh:path fleet:callerLabelKey ;\n        sh:maxCount 1 ;",
            ),
            (
                "dropped-label-val-minCount",
                "    sh:property [\n        sh:path fleet:callerLabelValue ;\n        sh:minCount 1 ;\n        sh:maxCount 1 ;",
                "    sh:property [\n        sh:path fleet:callerLabelValue ;\n        sh:maxCount 1 ;",
            ),
            (
                "dropped-label-key-maxCount",
                "    sh:property [\n        sh:path fleet:callerLabelKey ;\n        sh:minCount 1 ;\n        sh:maxCount 1 ;",
                "    sh:property [\n        sh:path fleet:callerLabelKey ;\n        sh:minCount 1 ;",
            ),
        ]
        base_shapes_text = (ROOT / "ontology" / "shapes" / "platform.ttl").read_text(encoding="utf-8")
        base_plat_graph = ont.Graph().parse(ROOT / "ontology" / "platform.ttl", format="turtle")
        for label, old, new in shape_mutations:
            with self.subTest(shape_drift=label):
                self.assertIn(old, base_shapes_text, f"missing anchor for {label}")
                mutated_shapes = base_shapes_text.replace(old, new, 1)
                g = ont.Graph()
                g += base_plat_graph
                g.parse(data=mutated_shapes, format="turtle")
                self.assertIn("ONT_SCHEMA_PARITY_MISMATCH", {f.code for f in ont.check_schema_parity(ROOT, g, g)})

        # 3. Duplicate SKOS concept sharing skos:notation in a new ConceptScheme fails closed end-to-end.
        with tempfile.TemporaryDirectory(prefix="ws-ont-dup-desk-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            plat = root / "ontology" / "platform.ttl"
            plat.write_text(
                plat.read_text(encoding="utf-8")
                + '\nfleet:DesktopCodexMode-pod-dup a fleet:DesktopCodexMode ; skos:inScheme fleet:DesktopCodexMode ; skos:notation "pod" .\n',
                encoding="utf-8",
            )
            self.assertIn("ONT_SCHEMA_PARITY_MISMATCH", {f.code for f in ont.validate_repository(root)})

    def test_ws_ux3_terminal_boundaries_fail_closed(self) -> None:
        profile, tier1, tier2 = _load_core_graphs()

        def validate_t4_ok(t4_ttl: str, label: str) -> None:
            findings = ont.validate_cross_tier_composition(
                profile,
                tier1,
                tier2,
                ont.SYNTHETIC_TIER3_ENTERPRISE_A,
                tier3_label=label,
                tier3_namespace=ont.EX_NS,
                tier4_ttl=t4_ttl,
            )
            self.assertEqual(findings, [], f"{label}: {[f.format() for f in findings]}")

        # Positive controls: root terminal path without desktop, false flags, and 1/0/1 bounds pass cleanly.
        pos_root_term = (
            ont.SYNTHETIC_TIER4_INSTANCES
            + """
inst:terminal-root-only a fleet:StreamTerminal ;
    fleet:terminalNamespace "term-root" ;
    fleet:terminalService "term-root-broker" ;
    fleet:terminalPort 7681 ;
    fleet:terminalPath "/" ;
    fleet:terminalRole "operator" ;
    fleet:terminalMaxSessionsPerUser 1 ;
    fleet:terminalMaxTotalSessions 1 ;
    fleet:terminalWarmPoolSize 0 ;
    fleet:terminalIdleTimeoutMinutes 5 ;
    fleet:terminalAllowNativeAttach false ;
    fleet:terminalCockpitSplitPane false .

inst:stream-root-only a fleet:Stream ;
    fleet:streamName "root-term" ;
    fleet:streamLifecycle fleet:StreamLifecycle-active ;
    fleet:streamAccess fleet:StreamAccess-gitops ;
    fleet:streamPool fleet:StreamPool-shared ;
    fleet:streamRuntime fleet:StreamRuntime-default ;
    fleet:streamUsesKernel false ;
    fleet:streamModelTokensPerDay 0 ;
    fleet:streamDataClass inst:class-normal ;
    fleet:belongsToFactory inst:factory-alpha ;
    fleet:streamTerminal inst:terminal-root-only .
"""
        )
        validate_t4_ok(pos_root_term, "pos-terminal-root-only")

        # Table-driven session-bound boundary proof for EVERY threshold k = 2..8 + defaults (M3).
        base_term = ont.SYNTHETIC_TIER4_INSTANCES
        for k in range(2, 9):
            with self.subTest(per_user_threshold=k):
                t_fail = (
                    base_term.replace("fleet:terminalMaxSessionsPerUser 4 ;", f"fleet:terminalMaxSessionsPerUser {k} ;", 1)
                    .replace("fleet:terminalWarmPoolSize 3 ;", "fleet:terminalWarmPoolSize 0 ;", 1)
                    .replace("fleet:terminalMaxTotalSessions 16 ;", f"fleet:terminalMaxTotalSessions {k - 1} ;", 1)
                )
                self._assert_shacl_fails_on(profile, tier1, tier2, t_fail, "terminal-workbench", f"per-user-fail-{k}")
                t_ok = (
                    base_term.replace("fleet:terminalMaxSessionsPerUser 4 ;", f"fleet:terminalMaxSessionsPerUser {k} ;", 1)
                    .replace("fleet:terminalWarmPoolSize 3 ;", "fleet:terminalWarmPoolSize 0 ;", 1)
                    .replace("fleet:terminalMaxTotalSessions 16 ;", f"fleet:terminalMaxTotalSessions {k} ;", 1)
                )
                validate_t4_ok(t_ok, f"per-user-ok-{k}")

            with self.subTest(warm_pool_threshold=k):
                w_fail = (
                    base_term.replace("fleet:terminalMaxSessionsPerUser 4 ;", "fleet:terminalMaxSessionsPerUser 1 ;", 1)
                    .replace("fleet:terminalWarmPoolSize 3 ;", f"fleet:terminalWarmPoolSize {k} ;", 1)
                    .replace("fleet:terminalMaxTotalSessions 16 ;", f"fleet:terminalMaxTotalSessions {k - 1} ;", 1)
                )
                self._assert_shacl_fails_on(profile, tier1, tier2, w_fail, "terminal-workbench", f"warm-pool-fail-{k}")
                w_ok = (
                    base_term.replace("fleet:terminalMaxSessionsPerUser 4 ;", "fleet:terminalMaxSessionsPerUser 1 ;", 1)
                    .replace("fleet:terminalWarmPoolSize 3 ;", f"fleet:terminalWarmPoolSize {k} ;", 1)
                    .replace("fleet:terminalMaxTotalSessions 16 ;", f"fleet:terminalMaxTotalSessions {k} ;", 1)
                )
                validate_t4_ok(w_ok, f"warm-pool-ok-{k}")

        # Isolated W26 test: attach a fresh owned terminal to `inst:stream-ingest` (which already satisfies
        # sandboxed + usesKernel=false + modelTokensPerDay=0 + pushBroker) so ONLY W26 fires (M3).
        w26_isolated = (
            base_term.replace(
                "    fleet:streamPushBroker inst:pushbroker-ingest .",
                "    fleet:streamPushBroker inst:pushbroker-ingest ;\n    fleet:streamTerminal inst:terminal-for-ingest .",
                1,
            )
            + """
inst:terminal-for-ingest a fleet:StreamTerminal ;
    fleet:terminalNamespace "ingest-term" ;
    fleet:terminalService "ingest-term-broker" ;
    fleet:terminalPort 7681 ;
    fleet:terminalRole "operator" .
"""
        )

        # Negative cases: every WS-UX-3a boundary + H1 unconfounded newlines + H2 ^^xsd:string + M1 + L6 fails closed on exact focus node.
        neg_cases: list[tuple[str, str, str]] = [
            ("ns-kube-system", "terminal-workbench", base_term.replace('fleet:terminalNamespace "workbench"', 'fleet:terminalNamespace "kube-system"', 1)),
            ("ns-kube-system-typed", "terminal-workbench", base_term.replace('fleet:terminalNamespace "workbench"', 'fleet:terminalNamespace "kube-system"^^xsd:string', 1)),
            ("ns-workbench-newline", "terminal-workbench", base_term.replace('fleet:terminalNamespace "workbench"', 'fleet:terminalNamespace "workbench\\n"', 1)),
            ("svc-mcp-ingress", "terminal-workbench", base_term.replace('fleet:terminalService "terminal-broker"', 'fleet:terminalService "mcp-ingress"', 1)),
            ("svc-mcp-ingress-typed", "terminal-workbench", base_term.replace('fleet:terminalService "terminal-broker"', 'fleet:terminalService "mcp-ingress"^^xsd:string', 1)),
            ("svc-broker-newline", "terminal-workbench", base_term.replace('fleet:terminalService "terminal-broker"', 'fleet:terminalService "terminal-broker\\n"', 1)),
            ("path-oauth2", "terminal-workbench", base_term.replace('fleet:terminalPath "/terminal/"', 'fleet:terminalPath "/oauth2/callback/"', 1)),
            ("path-trailing-newline", "terminal-workbench", base_term.replace('fleet:terminalPath "/terminal/"', 'fleet:terminalPath "/terminal/\\n"', 1)),
            ("role-trailing-newline", "terminal-workbench", base_term.replace('fleet:terminalRole "developer"', 'fleet:terminalRole "developer\\n"', 1)),
            ("port-zero", "terminal-workbench", base_term.replace("fleet:terminalPort 7681 ;", "fleet:terminalPort 0 ;", 1)),
            ("port-too-high", "terminal-workbench", base_term.replace("fleet:terminalPort 7681 ;", "fleet:terminalPort 65536 ;", 1)),
            ("missing-role", "terminal-workbench", base_term.replace('    fleet:terminalRole "developer" ;\n', "", 1)),
            ("max-per-user-0", "terminal-workbench", base_term.replace("fleet:terminalMaxSessionsPerUser 4 ;", "fleet:terminalMaxSessionsPerUser 0 ;", 1)),
            ("max-per-user-9", "terminal-workbench", base_term.replace("fleet:terminalMaxSessionsPerUser 4 ;", "fleet:terminalMaxSessionsPerUser 9 ;", 1)),
            ("max-total-0", "terminal-workbench", base_term.replace("fleet:terminalMaxTotalSessions 16 ;", "fleet:terminalMaxTotalSessions 0 ;", 1)),
            ("max-total-65", "terminal-workbench", base_term.replace("fleet:terminalMaxTotalSessions 16 ;", "fleet:terminalMaxTotalSessions 65 ;", 1)),
            ("warm-pool-neg", "terminal-workbench", base_term.replace("fleet:terminalWarmPoolSize 3 ;", "fleet:terminalWarmPoolSize -1 ;", 1)),
            ("warm-pool-9", "terminal-workbench", base_term.replace("fleet:terminalWarmPoolSize 3 ;", "fleet:terminalWarmPoolSize 9 ;", 1)),
            ("idle-too-low", "terminal-workbench", base_term.replace("fleet:terminalIdleTimeoutMinutes 60 ;", "fleet:terminalIdleTimeoutMinutes 4 ;", 1)),
            ("idle-too-high", "terminal-workbench", base_term.replace("fleet:terminalIdleTimeoutMinutes 60 ;", "fleet:terminalIdleTimeoutMinutes 1441 ;", 1)),
            (
                "total-lt-per-user-default",
                "terminal-workbench",
                base_term.replace("    fleet:terminalMaxSessionsPerUser 4 ;\n", "", 1)
                .replace("fleet:terminalWarmPoolSize 3 ;", "fleet:terminalWarmPoolSize 0 ;", 1)
                .replace("fleet:terminalMaxTotalSessions 16 ;", "fleet:terminalMaxTotalSessions 3 ;", 1),
            ),
            (
                "total-lt-warm-pool-default",
                "terminal-workbench",
                base_term.replace("fleet:terminalMaxSessionsPerUser 4 ;", "fleet:terminalMaxSessionsPerUser 1 ;", 1)
                .replace("    fleet:terminalWarmPoolSize 3 ;\n", "", 1)
                .replace("fleet:terminalMaxTotalSessions 16 ;", "fleet:terminalMaxTotalSessions 2 ;", 1),
            ),
            ("native-attach-non-bool", "terminal-workbench", base_term.replace("fleet:terminalAllowNativeAttach true ;", 'fleet:terminalAllowNativeAttach "yes" ;', 1)),
            ("split-pane-non-bool", "terminal-workbench", base_term.replace("fleet:terminalCockpitSplitPane true ;", 'fleet:terminalCockpitSplitPane "yes" ;', 1)),
            (
                "w5-isolated-origin-with-terminal",
                "stream-workbench",
                base_term.replace(
                    "    fleet:streamTerminal inst:terminal-workbench .",
                    "    fleet:streamIsolatedConfirmationOrigin true ;\n    fleet:streamTerminal inst:terminal-workbench .",
                    1,
                ),
            ),
            (
                "w5-isolated-origin-lexical-1-bool",
                "stream-workbench",
                base_term.replace(
                    "    fleet:streamTerminal inst:terminal-workbench .",
                    '    fleet:streamIsolatedConfirmationOrigin "1"^^xsd:boolean ;\n    fleet:streamTerminal inst:terminal-workbench .',
                    1,
                ),
            ),
            ("w26-terminal-with-push-broker-isolated", "stream-ingest", w26_isolated),
            (
                "m1-stream-core-missing-modelTokensPerDay",
                "stream-core",
                base_term.replace("    fleet:streamUsesKernel true ;\n    fleet:streamModelTokensPerDay 2000000 ;", "    fleet:streamUsesKernel true ;", 1),
            ),
            ("h1-factory-name-newline", "factory-alpha", base_term.replace('fleet:factoryName "alpha"', 'fleet:factoryName "alpha\\n"', 1)),
            ("h1-stream-name-newline", "stream-core", base_term.replace('fleet:streamName "core"', 'fleet:streamName "core\\n"', 1)),
            ("h1-task-id-newline", "task-standing", base_term.replace('fleet:taskId "betrieb/core"', 'fleet:taskId "betrieb/core\\n"', 1)),
            ("h1-adapter-name-newline", "adapter-ledger", base_term.replace('fleet:adapterName "ledger"', 'fleet:adapterName "ledger\\n"', 1)),
            ("h1-dataclass-name-newline", "class-normal", base_term.replace('fleet:dataClassName "normal"', 'fleet:dataClassName "normal\\n"', 1)),
        ]
        for label, focus_local, bad_t4 in neg_cases:
            with self.subTest(case=label):
                self._assert_shacl_fails_on(profile, tier1, tier2, bad_t4, focus_local, label)

    def test_ws_ux4_desktop_and_work_volume_boundaries_fail_closed(self) -> None:
        profile, tier1, tier2 = _load_core_graphs()

        def validate_t4_ok(t4_ttl: str, label: str) -> None:
            findings = ont.validate_cross_tier_composition(
                profile,
                tier1,
                tier2,
                ont.SYNTHETIC_TIER3_ENTERPRISE_A,
                tier3_label=label,
                tier3_namespace=ont.EX_NS,
                tier4_ttl=t4_ttl,
            )
            self.assertEqual(findings, [], f"{label}: {[f.format() for f in findings]}")

        # Positive controls: alternate desktop enum values + every valid workVolume boundary size pass.
        alt_desktop = (
            ont.SYNTHETIC_TIER4_INSTANCES.replace(
                "fleet:desktopCodexMode fleet:DesktopCodexMode-pod ;",
                "fleet:desktopCodexMode fleet:DesktopCodexMode-tab ;",
                1,
            )
            .replace(
                "fleet:desktopStorageMode fleet:DesktopStorageMode-ephemeral ;",
                "fleet:desktopStorageMode fleet:DesktopStorageMode-browser-cache ;",
                1,
            )
            .replace(
                "fleet:desktopRoutingJudge fleet:DesktopRoutingJudge-table-only ;",
                "fleet:desktopRoutingJudge fleet:DesktopRoutingJudge-gateway-systemone ;",
                1,
            )
        )
        validate_t4_ok(alt_desktop, "pos-desktop-alt-enums")

        for valid_size in ("1Gi", "1.5Gi", "100Gi", "100.0Gi", "1024Mi", "102400Mi", "2G", "107G"):
            with self.subTest(valid_size=valid_size):
                pos_t4 = ont.SYNTHETIC_TIER4_INSTANCES.replace('fleet:workVolumeSize "20Gi"', f'fleet:workVolumeSize "{valid_size}"', 1)
                validate_t4_ok(pos_t4, f"pos-size-{valid_size}")

        # Negative cases: every WS-UX-4a desktop & workVolume boundary + H1/H2/L4 fails closed on exact focus node.
        base_t4 = ont.SYNTHETIC_TIER4_INSTANCES
        neg_cases: list[tuple[str, str, str]] = [
            ("desktop-forbids-root-terminal-path", "terminal-workbench", base_t4.replace('fleet:terminalPath "/terminal/"', 'fleet:terminalPath "/"', 1)),
            ("desktop-forbids-root-terminal-path-typed", "terminal-workbench", base_t4.replace('fleet:terminalPath "/terminal/"', 'fleet:terminalPath "/"^^xsd:string', 1)),
            ("desktop-root-path", "desktop-workbench", base_t4.replace('fleet:desktopPath "/desktop/"', 'fleet:desktopPath "/"', 1)),
            ("desktop-oauth2-path", "desktop-workbench", base_t4.replace('fleet:desktopPath "/desktop/"', 'fleet:desktopPath "/oauth2/start/"', 1)),
            ("desktop-path-newline", "desktop-workbench", base_t4.replace('fleet:desktopPath "/desktop/"', 'fleet:desktopPath "/desktop/\\n"', 1)),
            (
                "non-canonical-codexMode",
                "desktop-workbench",
                base_t4.replace("fleet:desktopCodexMode fleet:DesktopCodexMode-pod", "fleet:desktopCodexMode inst:fake-cm", 1)
                + "\ninst:fake-cm a fleet:DesktopCodexMode .\n",
            ),
            (
                "non-canonical-storageMode",
                "desktop-workbench",
                base_t4.replace("fleet:desktopStorageMode fleet:DesktopStorageMode-ephemeral", "fleet:desktopStorageMode inst:fake-sm", 1)
                + "\ninst:fake-sm a fleet:DesktopStorageMode .\n",
            ),
            (
                "non-canonical-routingJudge",
                "desktop-workbench",
                base_t4.replace("fleet:desktopRoutingJudge fleet:DesktopRoutingJudge-table-only", "fleet:desktopRoutingJudge inst:fake-rj", 1)
                + "\ninst:fake-rj a fleet:DesktopRoutingJudge .\n",
            ),
            (
                "non-canonical-workVolumeMode",
                "workvol-ephemeral",
                base_t4.replace("fleet:workVolumeMode fleet:DesktopWorkVolumeMode-ephemeral", "fleet:workVolumeMode inst:fake-wv", 1)
                + "\ninst:fake-wv a fleet:DesktopWorkVolumeMode .\n",
            ),
            (
                "ephemeral-with-size",
                "workvol-ephemeral",
                base_t4.replace(
                    "inst:workvol-ephemeral a fleet:DesktopWorkVolume ;\n    fleet:workVolumeMode fleet:DesktopWorkVolumeMode-ephemeral .",
                    'inst:workvol-ephemeral a fleet:DesktopWorkVolume ;\n    fleet:workVolumeMode fleet:DesktopWorkVolumeMode-ephemeral ;\n    fleet:workVolumeSize "10Gi" .',
                    1,
                ),
            ),
            (
                "persistent-missing-size",
                "workvol-workbench",
                base_t4.replace(
                    '    fleet:workVolumeMode fleet:DesktopWorkVolumeMode-persistent-per-user ;\n    fleet:workVolumeSize "20Gi" .',
                    "    fleet:workVolumeMode fleet:DesktopWorkVolumeMode-persistent-per-user .",
                    1,
                ),
            ),
            ("workvol-size-newline", "workvol-workbench", base_t4.replace('fleet:workVolumeSize "20Gi"', 'fleet:workVolumeSize "20Gi\\n"', 1)),
            (
                "orphan-workvol",
                "workvol-orphan",
                base_t4 + "\ninst:workvol-orphan a fleet:DesktopWorkVolume ;\n    fleet:workVolumeMode fleet:DesktopWorkVolumeMode-ephemeral .\n",
            ),
        ]
        for bad_size in ("512Mi", "1023Mi", "102401Mi", "0Gi", "101Gi", "100.1Gi", "1G", "108G", "1Ti"):
            neg_cases.append(
                (
                    f"invalid-size-{bad_size}",
                    "workvol-workbench",
                    base_t4.replace('fleet:workVolumeSize "20Gi"', f'fleet:workVolumeSize "{bad_size}"', 1),
                )
            )
        for label, focus_local, bad_t4 in neg_cases:
            with self.subTest(case=label):
                self._assert_shacl_fails_on(profile, tier1, tier2, bad_t4, focus_local, label)

    def test_nc5_push_broker_boundaries_fail_closed(self) -> None:
        profile, tier1, tier2 = _load_core_graphs()

        base_t4 = ont.SYNTHETIC_TIER4_INSTANCES
        too_many_spiffe = ", ".join(f'"spiffe://example.org/adapter/broker-{i}"' for i in range(17))
        neg_cases: list[tuple[str, str, str]] = [
            ("zero-egress-false", "pushbroker-ingest", base_t4.replace("fleet:pushBrokerZeroEgress true ;", "fleet:pushBrokerZeroEgress false ;", 1)),
            ("ingress-port-0", "pushbroker-ingest", base_t4.replace("fleet:pushBrokerIngressPort 8080 ;", "fleet:pushBrokerIngressPort 0 ;", 1)),
            ("ingress-port-65536", "pushbroker-ingest", base_t4.replace("fleet:pushBrokerIngressPort 8080 ;", "fleet:pushBrokerIngressPort 65536 ;", 1)),
            (
                "caller-ns-stream-prefix",
                "pushbroker-ingest",
                base_t4.replace('fleet:pushBrokerAllowedCallerNamespace "intake-gateway"', 'fleet:pushBrokerAllowedCallerNamespace "stream-alpha"', 1),
            ),
            (
                "caller-ns-newline",
                "pushbroker-ingest",
                base_t4.replace('fleet:pushBrokerAllowedCallerNamespace "intake-gateway"', 'fleet:pushBrokerAllowedCallerNamespace "intake-gateway\\n"', 1),
            ),
            (
                "caller-selector-missing",
                "pushbroker-ingest",
                base_t4.replace("    fleet:pushBrokerAllowedCallerPodSelector inst:caller-label-app ;\n", "", 1),
            ),
            (
                "caller-selector-io-kubernetes",
                "caller-label-app",
                base_t4.replace('fleet:callerLabelKey "app.kubernetes.io/name"', 'fleet:callerLabelKey "io.kubernetes.pod.name"', 1),
            ),
            (
                "caller-selector-io-cilium",
                "caller-label-app",
                base_t4.replace('fleet:callerLabelKey "app.kubernetes.io/name"', 'fleet:callerLabelKey "io.cilium.k8s.policy.cluster"', 1),
            ),
            (
                "caller-selector-key-newline",
                "caller-label-app",
                base_t4.replace('fleet:callerLabelKey "app.kubernetes.io/name"', 'fleet:callerLabelKey "app.kubernetes.io/name\\n"', 1),
            ),
            (
                "caller-selector-val-newline",
                "caller-label-app",
                base_t4.replace('fleet:callerLabelValue "intake-broker"', 'fleet:callerLabelValue "intake-broker\\n"', 1),
            ),
            (
                "caller-selector-missing-key",
                "caller-label-app",
                base_t4.replace('    fleet:callerLabelKey "app.kubernetes.io/name" ;\n', "", 1),
            ),
            (
                "caller-selector-empty-key",
                "caller-label-app",
                base_t4.replace('fleet:callerLabelKey "app.kubernetes.io/name"', 'fleet:callerLabelKey ""', 1),
            ),
            (
                "caller-selector-missing-value",
                "caller-label-app",
                base_t4.replace('    fleet:callerLabelKey "app.kubernetes.io/name" ;\n    fleet:callerLabelValue "intake-broker" .', '    fleet:callerLabelKey "app.kubernetes.io/name" .', 1),
            ),
            (
                "caller-selector-duplicate-key",
                "caller-label-app",
                base_t4.replace('fleet:callerLabelKey "app.kubernetes.io/name" ;', 'fleet:callerLabelKey "app.kubernetes.io/name", "component" ;', 1),
            ),
            (
                "caller-selector-duplicate-value",
                "caller-label-app",
                base_t4.replace('fleet:callerLabelValue "intake-broker" .', 'fleet:callerLabelValue "intake-broker", "alt-broker" .', 1),
            ),
            (
                "caller-selector-orphan",
                "orphan-label",
                base_t4 + '\ninst:orphan-label a fleet:PushBrokerCallerLabel ;\n    fleet:callerLabelKey "app" ;\n    fleet:callerLabelValue "x" .\n',
            ),
            (
                "caller-selector-shared",
                "caller-label-app",
                base_t4
                + """
inst:pushbroker-second a fleet:PushBrokerProfile ;
    fleet:pushBrokerZeroEgress true ;
    fleet:pushBrokerIngressPort 8081 ;
    fleet:pushBrokerAllowedCallerNamespace "intake-gateway" ;
    fleet:pushBrokerAllowedCallerPodSelector inst:caller-label-app ;
    fleet:pushBrokerAllowedCallerSpiffeId "spiffe://example.org/adapter/intake-broker-2" .

inst:stream-ingest-2 a fleet:Stream ;
    fleet:streamName "ingest-2" ;
    fleet:streamLifecycle fleet:StreamLifecycle-active ;
    fleet:streamAccess fleet:StreamAccess-gitops ;
    fleet:streamPool fleet:StreamPool-shared ;
    fleet:streamRuntime fleet:StreamRuntime-sandboxed ;
    fleet:streamUsesKernel false ;
    fleet:streamModelTokensPerDay 0 ;
    fleet:streamDataClass inst:class-normal ;
    fleet:belongsToFactory inst:factory-alpha ;
    fleet:streamPushBroker inst:pushbroker-second .
""",
            ),
            (
                "caller-spiffe-missing",
                "pushbroker-ingest",
                base_t4.replace(
                    '    fleet:pushBrokerAllowedCallerPodSelector inst:caller-label-app ;\n    fleet:pushBrokerAllowedCallerSpiffeId "spiffe://example.org/adapter/intake-broker" .',
                    "    fleet:pushBrokerAllowedCallerPodSelector inst:caller-label-app .",
                    1,
                ),
            ),
            (
                "caller-spiffe-non-spiffe-uri",
                "pushbroker-ingest",
                base_t4.replace('"spiffe://example.org/adapter/intake-broker"', '"https://example.org/adapter/intake-broker"', 1),
            ),
            (
                "caller-spiffe-newline",
                "pushbroker-ingest",
                base_t4.replace('"spiffe://example.org/adapter/intake-broker"', '"spiffe://example.org/adapter/intake-broker\\n"', 1),
            ),
            (
                "caller-spiffe-stream-path",
                "pushbroker-ingest",
                base_t4.replace('"spiffe://example.org/adapter/intake-broker"', '"spiffe://example.org/stream/alpha"', 1),
            ),
            (
                "caller-spiffe-stream-mixed-case",
                "pushbroker-ingest",
                base_t4.replace('"spiffe://example.org/adapter/intake-broker"', '"spiffe://example.org/Stream/alpha"', 1),
            ),
            (
                "caller-spiffe-over-16",
                "pushbroker-ingest",
                base_t4.replace('"spiffe://example.org/adapter/intake-broker"', too_many_spiffe, 1),
            ),
            (
                "push-broker-requires-sandboxed-runtime",
                "stream-ingest",
                base_t4.replace(
                    'inst:stream-ingest a fleet:Stream ;\n    fleet:streamName "ingest" ;\n    fleet:streamLifecycle fleet:StreamLifecycle-active ;\n    fleet:streamAccess fleet:StreamAccess-gitops ;\n    fleet:streamPool fleet:StreamPool-shared ;\n    fleet:streamRuntime fleet:StreamRuntime-sandboxed ;',
                    'inst:stream-ingest a fleet:Stream ;\n    fleet:streamName "ingest" ;\n    fleet:streamLifecycle fleet:StreamLifecycle-active ;\n    fleet:streamAccess fleet:StreamAccess-gitops ;\n    fleet:streamPool fleet:StreamPool-shared ;\n    fleet:streamRuntime fleet:StreamRuntime-default ;',
                    1,
                ),
            ),
            (
                "push-broker-forbids-usesKernel",
                "stream-ingest",
                base_t4.replace(
                    "    fleet:streamUsesKernel false ;\n    fleet:streamModelTokensPerDay 0 ;",
                    "    fleet:streamUsesKernel true ;\n    fleet:streamModelTokensPerDay 0 ;",
                    1,
                ),
            ),
            (
                "push-broker-malformed-bool-usesKernel",
                "stream-ingest",
                base_t4.replace(
                    "    fleet:streamUsesKernel false ;\n    fleet:streamModelTokensPerDay 0 ;",
                    '    fleet:streamUsesKernel "garbage"^^xsd:boolean ;\n    fleet:streamModelTokensPerDay 0 ;',
                    1,
                ),
            ),
            (
                "push-broker-requires-zero-tokens",
                "stream-ingest",
                base_t4.replace(
                    "    fleet:streamUsesKernel false ;\n    fleet:streamModelTokensPerDay 0 ;",
                    "    fleet:streamUsesKernel false ;\n    fleet:streamModelTokensPerDay 1 ;",
                    1,
                ),
            ),
            (
                "push-broker-missing-zero-tokens",
                "stream-ingest",
                base_t4.replace(
                    "    fleet:streamUsesKernel false ;\n    fleet:streamModelTokensPerDay 0 ;",
                    "    fleet:streamUsesKernel false ;",
                    1,
                ),
            ),
            (
                "push-broker-forbids-isolated-origin",
                "stream-ingest",
                base_t4.replace(
                    "    fleet:streamPushBroker inst:pushbroker-ingest .",
                    "    fleet:streamIsolatedConfirmationOrigin true ;\n    fleet:streamPushBroker inst:pushbroker-ingest .",
                    1,
                ),
            ),
        ]
        for label, focus_local, bad_t4 in neg_cases:
            with self.subTest(case=label):
                self._assert_shacl_fails_on(profile, tier1, tier2, bad_t4, focus_local, label)


if __name__ == "__main__":
    unittest.main()
