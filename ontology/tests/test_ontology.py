# Feature: WS-ONT-1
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


if __name__ == "__main__":
    unittest.main()
