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


class Tier2OntologyContractTests(unittest.TestCase):
    def test_repository_tier2_ontology_passes_all_checks(self) -> None:
        findings = ont.validate_repository(ROOT)
        self.assertEqual(findings, [], "\n".join(f.format() for f in findings))

    def test_planted_tier1_k_redeclaration_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-ont-k-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            platform = root / "ontology" / "platform.ttl"
            platform.write_text(
                platform.read_text(encoding="utf-8")
                + "\n@prefix k: <https://nexus.example.org/kernel#> .\n"
                + "k:FakeRedeclared a owl:Class .\n",
                encoding="utf-8",
            )
            findings = ont.validate_repository(root)
            codes = {f.code for f in findings}
            self.assertIn("ONT_TIER1_REDECLARATION", codes)

    def test_planted_cell_and_cell_placement_fail_closed(self) -> None:
        for forbidden_term in ("fleet:Cell", "fleet:CellPlacement", "fleet:ProjectSpace", "fleet:RunState"):
            with self.subTest(term=forbidden_term):
                with tempfile.TemporaryDirectory(prefix="ws-ont-cell-") as tmp:
                    root = _copy_repo_slice(Path(tmp))
                    platform = root / "ontology" / "platform.ttl"
                    platform.write_text(
                        platform.read_text(encoding="utf-8")
                        + f"\n{forbidden_term} a owl:Class .\n",
                        encoding="utf-8",
                    )
                    findings = ont.validate_repository(root)
                    codes = {f.code for f in findings}
                    self.assertIn("ONT_FORBIDDEN_CONCEPT", codes)

    def test_planted_tier3_domain_class_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-ont-ex-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            platform = root / "ontology" / "platform.ttl"
            platform.write_text(
                platform.read_text(encoding="utf-8")
                + "\n@prefix ex: <https://fabrik.example.org/ontologie/referenz#> .\n"
                + "ex:LeakedDomainClass a owl:Class .\n",
                encoding="utf-8",
            )
            findings = ont.validate_repository(root)
            codes = {f.code for f in findings}
            self.assertIn("ONT_TIER3_DOMAIN_TERM", codes)

    def test_planted_w7_installation_name_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-ont-w7-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            # Dynamically pick a forbidden name from fixtures/standalone/names.txt so this test embeds none.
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
            findings = ont.validate_repository(root)
            codes = {f.code for f in findings}
            self.assertIn("ONT_W7_FORBIDDEN_NAME", codes)

    def test_planted_usage_unit_and_enum_schema_mismatch_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-ont-unit-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            platform = root / "ontology" / "platform.ttl"
            text = platform.read_text(encoding="utf-8")
            mutated = text.replace('skos:notation "mcpu-s"', 'skos:notation "cpu-ms"', 1)
            self.assertNotEqual(text, mutated)
            platform.write_text(mutated, encoding="utf-8")
            findings = ont.validate_repository(root)
            codes = {f.code for f in findings}
            self.assertIn("ONT_SCHEMA_PARITY_MISMATCH", codes)

        with tempfile.TemporaryDirectory(prefix="ws-ont-enum-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            stream_schema_path = root / "schemas" / "stream.schema.json"
            schema = json.loads(stream_schema_path.read_text(encoding="utf-8"))
            schema["properties"]["stream"]["properties"]["lifecycle"]["enum"].append("archived")
            stream_schema_path.write_text(json.dumps(schema), encoding="utf-8")
            findings = ont.validate_repository(root)
            codes = {f.code for f in findings}
            self.assertIn("ONT_SCHEMA_PARITY_MISMATCH", codes)

    def test_planted_out_of_profile_shacl_term_and_implicit_class_target_fail_closed(self) -> None:
        # (e1) Out-of-profile SHACL term (`sh:and`).
        with tempfile.TemporaryDirectory(prefix="ws-ont-shacl-term-") as tmp:
            root = _copy_repo_slice(Path(tmp))
            shapes = root / "ontology" / "shapes" / "platform.ttl"
            shapes.write_text(
                shapes.read_text(encoding="utf-8")
                + "\nfleet:BadTermShape a sh:NodeShape ; sh:targetClass fleet:Factory ; sh:and ( fleet:FactoryShape ) .\n",
                encoding="utf-8",
            )
            findings = ont.validate_repository(root)
            codes = {f.code for f in findings}
            self.assertIn("ONT_SHACL_PROFILE", codes)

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
            findings = ont.validate_repository(root)
            codes = {f.code for f in findings}
            self.assertIn("ONT_SHACL_PROFILE", codes)

    def test_cross_tier_composition_rejects_tier3_redeclaring_tier2_term(self) -> None:
        profile = ont.Graph().parse(ROOT / "ontology" / "shacl-profile.ttl", format="turtle")
        tier1 = ont.Graph().parse(ROOT / "fixtures" / "kernel-contract" / "kernel.ttl", format="turtle")
        tier2 = ont.Graph().parse(ROOT / "ontology" / "platform.ttl", format="turtle")
        tier2.parse(ROOT / "ontology" / "shapes" / "platform.ttl", format="turtle")
        bad_tier3 = ont.SYNTHETIC_TIER3_ENTERPRISE_A + "\nfleet:Stream a owl:Class .\n"
        findings = ont.validate_cross_tier_composition(
            profile,
            tier1,
            tier2,
            bad_tier3,
            tier3_label="bad-tier3",
            tier3_namespace=ont.EX_NS,
        )
        codes = {f.code for f in findings}
        self.assertIn("ONT_TIER3_REDECLARATION", codes)

    def test_cross_tier_composition_accepts_disjoint_second_enterprise_namespace(self) -> None:
        profile = ont.Graph().parse(ROOT / "ontology" / "shacl-profile.ttl", format="turtle")
        tier1 = ont.Graph().parse(ROOT / "fixtures" / "kernel-contract" / "kernel.ttl", format="turtle")
        tier2 = ont.Graph().parse(ROOT / "ontology" / "platform.ttl", format="turtle")
        tier2.parse(ROOT / "ontology" / "shapes" / "platform.ttl", format="turtle")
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


if __name__ == "__main__":
    unittest.main()
