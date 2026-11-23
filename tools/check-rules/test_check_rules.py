#!/usr/bin/env python3
# Feature: WS0b
"""Planted-violation test suite for repository rule guards, clippy, and cargo-deny."""

from __future__ import annotations

from datetime import date
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import check_rules

REPO_ROOT = Path(__file__).resolve().parents[2]
TEST_TODAY = date(2026, 11, 23)


def _create_clean_repo(base: Path) -> Path:
    """Copies the minimal valid repository layout into a temporary directory."""
    for rel in (
        "Makefile",
        "rust-toolchain.toml",
        "deny.toml",
        "deps.txt",
        ".github/workflows/pre-ci.yml",
        "controller/Cargo.toml",
        "controller/Cargo.lock",
        "controller/clippy.toml",
        "controller/crates/workspace-bootstrap/Cargo.toml",
        "controller/crates/workspace-bootstrap/src/lib.rs",
    ):
        src = REPO_ROOT / rel
        dst = base / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    for sub in (
        "schemas",
        "charts/installation",
        "charts/boundary/templates",
        "charts/vcluster-values",
        "tools/sample",
        "harness",
        "fixtures/nordwerk",
        "fixtures/suedlicht",
    ):
        (base / sub).mkdir(parents=True, exist_ok=True)
    return base


class RepositoryChecksTest(unittest.TestCase):
    def test_real_repository_passes_all_checks(self) -> None:
        findings = check_rules.run_all_checks(REPO_ROOT)
        self.assertEqual(
            findings,
            [],
            msg="\n".join(f.format() for f in findings),
        )

    def test_clean_temp_repo_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertEqual(findings, [])

    def test_planted_w7_name_in_chart_template_fails(self) -> None:
        for planted in ("stream-nordwerk", "factory-suedlicht", "stream-lagerplanung"):
            with self.subTest(planted=planted), tempfile.TemporaryDirectory() as tmp:
                root = _create_clean_repo(Path(tmp))
                tpl = root / "charts" / "boundary" / "templates" / "namespace.yaml"
                tpl.write_text(f"metadata:\n  name: {planted}\n", encoding="utf-8")
                findings = check_rules.run_all_checks(root, today=TEST_TODAY)
                codes = {f.code for f in findings}
                self.assertIn("W7_FORBIDDEN_NAME", codes)

    def test_chart_and_controller_integration_tests_may_reference_w7_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            chart_test = root / "charts" / "tests" / "test_w7.py"
            chart_test.parent.mkdir(parents=True, exist_ok=True)
            chart_test.write_text(
                "# Feature: WS1c. W7 disjoint fixture test.\n"
                'FIXTURES = ("fixtures/nordwerk", "fixtures/suedlicht")\n',
                encoding="utf-8",
            )
            ctrl_test = (
                root
                / "controller"
                / "crates"
                / "workspace-bootstrap"
                / "tests"
                / "fixtures_test.rs"
            )
            ctrl_test.parent.mkdir(parents=True, exist_ok=True)
            ctrl_test.write_text(
                '#[test]\nfn loads_fixtures() { let _ = ("nordwerk", "suedlicht"); }\n',
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertEqual(findings, [])

    def test_planted_w7_legacy_name_in_controller_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            rs = root / "controller" / "crates" / "workspace-bootstrap" / "src" / "lib.rs"
            rs.write_text(
                rs.read_text(encoding="utf-8")
                + '\npub const LEGACY_CELL: &str = "bau-eu-central-1";\n',
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("W7_FORBIDDEN_NAME", {f.code for f in findings})

    def test_planted_unpinned_dependency_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            cargo = root / "controller" / "crates" / "workspace-bootstrap" / "Cargo.toml"
            cargo.write_text(
                cargo.read_text(encoding="utf-8") + '\n[dependencies]\nserde = "1.0.210"\n',
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("DEP_NOT_PINNED", {f.code for f in findings})

    def test_planted_unlisted_pinned_dependency_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            cargo = root / "controller" / "crates" / "workspace-bootstrap" / "Cargo.toml"
            cargo.write_text(
                cargo.read_text(encoding="utf-8") + '\n[dependencies]\nserde = "=1.0.210"\n',
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("DEP_UNLISTED", {f.code for f in findings})

    def test_planted_model_client_crate_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            cargo = root / "controller" / "crates" / "workspace-bootstrap" / "Cargo.toml"
            cargo.write_text(
                cargo.read_text(encoding="utf-8") + '\n[dependencies]\nasync-openai = "=0.25.0"\n',
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("DEP_MODEL_CLIENT", {f.code for f in findings})

    def test_planted_unsafe_block_in_rust_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            rs = root / "controller" / "crates" / "workspace-bootstrap" / "src" / "lib.rs"
            rs.write_text(
                rs.read_text(encoding="utf-8") + "\npub fn bad() { unsafe {} }\n",
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("RUST_UNSAFE", {f.code for f in findings})

    def test_planted_missing_and_unknown_feature_ids_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            rs = root / "controller" / "crates" / "workspace-bootstrap" / "src" / "extra.rs"
            rs.write_text("pub fn helper() -> u32 { 1 }\n", encoding="utf-8")
            bad_rs = root / "controller" / "crates" / "workspace-bootstrap" / "src" / "bad.rs"
            bad_rs.write_text("//! Feature: WS99z\npub fn helper() -> u32 { 2 }\n", encoding="utf-8")
            script = root / "tools" / "sample" / "run.sh"
            script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            harness_py = root / "harness" / "preflight.py"
            harness_py.write_text("print('ok')\n", encoding="utf-8")
            described_py = root / "harness" / "good.py"
            described_py.write_text(
                "# Feature: WS0c. Host preflight helper.\nprint('ok')\n", encoding="utf-8"
            )

            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            by_path = {(f.path, f.code) for f in findings}
            self.assertIn(
                ("controller/crates/workspace-bootstrap/src/extra.rs", "FEATURE_ID_MISSING"),
                by_path,
            )
            self.assertIn(
                ("controller/crates/workspace-bootstrap/src/bad.rs", "FEATURE_ID_UNKNOWN"),
                by_path,
            )
            self.assertIn(("tools/sample/run.sh", "FEATURE_ID_MISSING"), by_path)
            self.assertIn(("harness/preflight.py", "FEATURE_ID_MISSING"), by_path)
            self.assertNotIn("harness/good.py", {f.path for f in findings})

    def test_planted_missing_cargo_lock_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            (root / "controller" / "Cargo.lock").unlink()
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("CARGO_LOCK_MISSING", {f.code for f in findings})

    def test_planted_makefile_deny_version_mismatch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            mk = root / "Makefile"
            mk.write_text(
                mk.read_text(encoding="utf-8").replace("0.20.2", "0.19.0", 1),
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("DEP_PIN_MISMATCH", {f.code for f in findings})

    def test_planted_weakened_deny_yanked_policy_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            deny_path = root / "deny.toml"
            deny_path.write_text(
                deny_path.read_text(encoding="utf-8").replace('yanked = "deny"', 'yanked = "warn"'),
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("DENY_POLICY", {f.code for f in findings})

    def test_planted_invalid_json_schema_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            bad_schema = root / "schemas" / "broken.schema.json"
            bad_schema.write_text(
                '{"$schema": "https://json-schema.org/draft/2020-12/schema", "type": 12345}\n',
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("SCHEMA_INVALID", {f.code for f in findings})

    def test_valid_json_schema_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            good_schema = root / "schemas" / "sample.schema.json"
            good_schema.write_text(
                '{"$schema": "https://json-schema.org/draft/2020-12/schema",'
                ' "type": "object", "additionalProperties": false}\n',
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertEqual(findings, [])

    def test_planted_forbidden_license_in_deny_toml_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            deny_path = root / "deny.toml"
            deny_path.write_text(
                deny_path.read_text(encoding="utf-8").replace('"MIT",', '"MIT",\n    "GPL-3.0-only",'),
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("DENY_FORBIDDEN_LICENSE", {f.code for f in findings})

    def test_planted_too_new_dep_fails_7_day_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            deps_path = root / "deps.txt"
            deps_path.write_text(
                deps_path.read_text(encoding="utf-8")
                + "crate | fresh-crate | 1.0.0 | 2026-11-20 | 5000 | example-org (org) | MIT | pass | https://example.org/fresh\n",
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("DEP_TOO_NEW", {f.code for f in findings})

    def test_planted_unpinned_workflow_action_fails(self) -> None:
        for uses in ("actions/checkout@v7", "docker://alpine:latest"):
            with self.subTest(uses=uses), tempfile.TemporaryDirectory() as tmp:
                root = _create_clean_repo(Path(tmp))
                wf = root / ".github" / "workflows" / "extra.yml"
                wf.write_text(
                    "name: extra\non: [push]\njobs:\n  test:\n    runs-on: nexus-workspaces-runner\n"
                    f"    steps:\n      - uses: {uses}\n",
                    encoding="utf-8",
                )
                findings = check_rules.run_all_checks(root, today=TEST_TODAY)
                self.assertIn("WORKFLOW_ACTION_UNPINNED", {f.code for f in findings})

    def test_planted_hygiene_violations_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            (root / "fixtures" / "home.txt").write_text(
                "path = " + "/Us" + "ers/alice/workspace\n", encoding="utf-8"
            )
            (root / "fixtures" / "aws.txt").write_text(
                "arn:aws:iam::" + "123456" + "789012:role/example\n", encoding="utf-8"
            )
            (root / "fixtures" / "key.txt").write_text(
                "-----BEGIN RSA " + "PRIVATE" + " KEY-----\n", encoding="utf-8"
            )
            (root / "fixtures" / "attr.txt").write_text(
                "Co-Authored-By: " + "Cl" + "aude <noreply@" + "anthro" + "pic.com>\n",
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            codes = {f.code for f in findings}
            self.assertIn("HYGIENE_HOME_PATH", codes)
            self.assertIn("HYGIENE_AWS_ACCOUNT", codes)
            self.assertIn("HYGIENE_SECRET", codes)
            self.assertIn("HYGIENE_ATTRIBUTION", codes)

    def test_planted_unwrap_in_non_test_rust_rejected_by_clippy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            rs = root / "controller" / "crates" / "workspace-bootstrap" / "src" / "lib.rs"
            original = rs.read_text(encoding="utf-8")
            self.assertIn("#[cfg(test)]", original)
            rs.write_text(
                original.replace(
                    "#[cfg(test)]",
                    "pub fn planted_unwrap(input: Option<u32>) -> u32 {\n"
                    "    input.unwrap()\n"
                    "}\n\n"
                    "#[cfg(test)]",
                    1,
                ),
                encoding="utf-8",
            )
            env = {**os.environ, "CLIPPY_CONF_DIR": str(root / "controller")}
            proc = subprocess.run(
                [
                    "cargo",
                    "clippy",
                    "--manifest-path",
                    str(root / "controller" / "Cargo.toml"),
                    "--workspace",
                    "--all-targets",
                    "--all-features",
                    "--offline",
                    "--locked",
                    "--",
                    "-D",
                    "warnings",
                ],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, msg="expected clippy to reject unwrap()")
            combined = proc.stdout + proc.stderr
            self.assertTrue(
                "clippy::unwrap_used" in combined or "clippy::unwrap-used" in combined,
                msg=f"expected unwrap_used diagnostic, got:\n{combined}",
            )
            self.assertIn("input.unwrap()", combined)

    def test_planted_forbidden_and_proprietary_licenses_rejected_by_cargo_deny(self) -> None:
        for bad_license in ("GPL-3.0-only", "AGPL-3.0-only", "BUSL-1.1", "SSPL-1.0"):
            with self.subTest(license=bad_license), tempfile.TemporaryDirectory() as tmp:
                plant = Path(tmp) / "deny-plant"
                (plant / "src").mkdir(parents=True)
                (plant / "Cargo.toml").write_text(
                    "[package]\n"
                    'name = "deny-plant"\n'
                    'edition = "2024"\n'
                    'version = "0.0.0"\n'
                    f'license = "{bad_license}"\n\n'
                    "[workspace]\n",
                    encoding="utf-8",
                )
                (plant / "Cargo.lock").write_text(
                    "# This file is automatically @generated by Cargo.\n"
                    "version = 4\n\n"
                    "[[package]]\n"
                    'name = "deny-plant"\n'
                    'version = "0.0.0"\n',
                    encoding="utf-8",
                )
                (plant / "src" / "lib.rs").write_text("//! Feature: WS0b\n", encoding="utf-8")

                proc = subprocess.run(
                    [
                        "cargo",
                        "deny",
                        "--offline",
                        "--locked",
                        "--config",
                        str(REPO_ROOT / "deny.toml"),
                        "--manifest-path",
                        str(plant / "Cargo.toml"),
                        "check",
                        "licenses",
                    ],
                    cwd=REPO_ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    msg=f"expected cargo-deny to reject {bad_license}",
                )
                combined = proc.stdout + proc.stderr
                self.assertIn("licenses FAILED", combined)
                self.assertIn("rejected: license is not explicitly allowed", combined)

        for proprietary in ("LicenseRef-Proprietary", "BSL-1.1"):
            with self.subTest(license=proprietary), tempfile.TemporaryDirectory() as tmp:
                plant = Path(tmp) / "prop-plant"
                (plant / "src").mkdir(parents=True)
                (plant / "Cargo.toml").write_text(
                    "[package]\n"
                    'name = "prop-plant"\n'
                    'edition = "2024"\n'
                    'version = "0.0.0"\n'
                    f'license = "{proprietary}"\n\n'
                    "[workspace]\n",
                    encoding="utf-8",
                )
                (plant / "Cargo.lock").write_text(
                    "# This file is automatically @generated by Cargo.\n"
                    "version = 4\n\n"
                    "[[package]]\n"
                    'name = "prop-plant"\n'
                    'version = "0.0.0"\n',
                    encoding="utf-8",
                )
                (plant / "src" / "lib.rs").write_text("//! Feature: WS0b\n", encoding="utf-8")
                proc = subprocess.run(
                    [
                        "cargo",
                        "deny",
                        "--offline",
                        "--locked",
                        "--config",
                        str(REPO_ROOT / "deny.toml"),
                        "--manifest-path",
                        str(plant / "Cargo.toml"),
                        "check",
                        "licenses",
                    ],
                    cwd=REPO_ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0)
                combined = proc.stdout + proc.stderr
                self.assertIn("licenses FAILED", combined)

    def test_planted_unlisted_source_rejected_by_cargo_deny(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            dep = tmp_root / "unlisted-git-dep"
            (dep / "src").mkdir(parents=True)
            (dep / "Cargo.toml").write_text(
                "[package]\n"
                'name = "unlisted-git-dep"\n'
                'edition = "2024"\n'
                'version = "0.1.0"\n'
                'license = "MIT"\n',
                encoding="utf-8",
            )
            (dep / "src" / "lib.rs").write_text("//! Feature: WS0b\n", encoding="utf-8")
            subprocess.run(["git", "init", "-q"], cwd=dep, check=True)
            subprocess.run(["git", "add", "."], cwd=dep, check=True)
            subprocess.run(
                [
                    "git",
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.invalid",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-q",
                    "-m",
                    "init",
                ],
                cwd=dep,
                check=True,
            )

            plant = tmp_root / "source-plant"
            (plant / "src").mkdir(parents=True)
            (plant / "Cargo.toml").write_text(
                "[package]\n"
                'name = "source-plant"\n'
                'edition = "2024"\n'
                'version = "0.0.0"\n'
                "publish = false\n\n"
                "[dependencies]\n"
                f'unlisted-git-dep = {{ git = "{dep.as_uri()}" }}\n\n'
                "[workspace]\n",
                encoding="utf-8",
            )
            (plant / "src" / "lib.rs").write_text("//! Feature: WS0b\n", encoding="utf-8")
            subprocess.run(
                [
                    "cargo",
                    "generate-lockfile",
                    "--manifest-path",
                    str(plant / "Cargo.toml"),
                ],
                cwd=plant,
                check=True,
                capture_output=True,
                text=True,
            )

            proc = subprocess.run(
                [
                    "cargo",
                    "deny",
                    "--offline",
                    "--locked",
                    "--config",
                    str(REPO_ROOT / "deny.toml"),
                    "--manifest-path",
                    str(plant / "Cargo.toml"),
                    "check",
                    "sources",
                ],
                cwd=plant,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                proc.returncode,
                0,
                msg="expected cargo-deny to reject unlisted git source",
            )
            combined = proc.stdout + proc.stderr
            self.assertIn("sources FAILED", combined)
            self.assertIn("error[source-not-allowed]", combined)

    def test_planted_banned_model_crate_rejected_by_cargo_deny(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            dep = tmp_root / "async-openai"
            (dep / "src").mkdir(parents=True)
            (dep / "Cargo.toml").write_text(
                "[package]\n"
                'name = "async-openai"\n'
                'edition = "2024"\n'
                'version = "0.1.0"\n'
                'license = "MIT"\n',
                encoding="utf-8",
            )
            (dep / "src" / "lib.rs").write_text("//! Feature: WS0b\n", encoding="utf-8")
            plant = tmp_root / "ban-plant"
            (plant / "src").mkdir(parents=True)
            (plant / "Cargo.toml").write_text(
                "[package]\n"
                'name = "ban-plant"\n'
                'edition = "2024"\n'
                'version = "0.0.0"\n'
                "publish = false\n\n"
                "[dependencies]\n"
                f'async-openai = {{ path = "{dep.as_posix()}" }}\n\n'
                "[workspace]\n",
                encoding="utf-8",
            )
            (plant / "src" / "lib.rs").write_text("//! Feature: WS0b\n", encoding="utf-8")
            subprocess.run(
                [
                    "cargo",
                    "generate-lockfile",
                    "--offline",
                    "--manifest-path",
                    str(plant / "Cargo.toml"),
                ],
                cwd=plant,
                check=True,
                capture_output=True,
                text=True,
            )
            proc = subprocess.run(
                [
                    "cargo",
                    "deny",
                    "--offline",
                    "--locked",
                    "--config",
                    str(REPO_ROOT / "deny.toml"),
                    "--manifest-path",
                    str(plant / "Cargo.toml"),
                    "check",
                    "bans",
                ],
                cwd=plant,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            combined = proc.stdout + proc.stderr
            self.assertIn("bans FAILED", combined)
            self.assertIn("error[banned]", combined)

    def test_makefile_check_tests_discovers_suite_patterns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            # Empty suites pass cleanly.
            empty_proc = subprocess.run(
                ["make", "check-tests"], cwd=root, capture_output=True, text=True, check=False
            )
            self.assertEqual(empty_proc.returncode, 0, msg=empty_proc.stdout + empty_proc.stderr)

            # Passing tests in harness/tests (test_*.py) and charts/tests (*_test.py) are discovered.
            h_test = root / "harness" / "tests" / "test_preflight.py"
            h_test.parent.mkdir(parents=True, exist_ok=True)
            h_test.write_text(
                "# Feature: WS0c\nimport unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_ok(self):\n        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            c_test = root / "charts" / "tests" / "boundary_test.py"
            c_test.parent.mkdir(parents=True, exist_ok=True)
            c_test.write_text(
                "# Feature: WS1c\nimport unittest\n"
                "class C(unittest.TestCase):\n"
                "    def test_ok(self):\n        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            pass_proc = subprocess.run(
                ["make", "check-tests"], cwd=root, capture_output=True, text=True, check=False
            )
            self.assertEqual(pass_proc.returncode, 0, msg=pass_proc.stdout + pass_proc.stderr)
            combined_pass = pass_proc.stdout + pass_proc.stderr
            self.assertIn("test_ok (test_preflight.T", combined_pass)
            self.assertIn("test_ok (boundary_test.C", combined_pass)

            # A planted failure in charts/tests fails make check-tests.
            c_test.write_text(
                "# Feature: WS1c\nimport unittest\n"
                "class C(unittest.TestCase):\n"
                "    def test_fail(self):\n        self.fail('planted')\n",
                encoding="utf-8",
            )
            fail_proc = subprocess.run(
                ["make", "check-tests"], cwd=root, capture_output=True, text=True, check=False
            )
            self.assertNotEqual(fail_proc.returncode, 0)
            self.assertIn("planted", fail_proc.stdout + fail_proc.stderr)

    def test_makefile_check_helm_skips_empty_and_validates_present_charts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            empty_proc = subprocess.run(
                ["make", "check-helm"], cwd=root, capture_output=True, text=True, check=False
            )
            self.assertEqual(empty_proc.returncode, 0, msg=empty_proc.stdout + empty_proc.stderr)
            self.assertIn("skipping helm lint", empty_proc.stdout + empty_proc.stderr)

            if shutil.which("helm") is None:
                return

            chart_dir = root / "charts" / "boundary"
            (chart_dir / "Chart.yaml").write_text(
                "apiVersion: v2\nname: boundary\nversion: 0.1.0\n",
                encoding="utf-8",
            )
            (chart_dir / "templates" / "cm.yaml").write_text(
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: sample\n",
                encoding="utf-8",
            )
            ok_proc = subprocess.run(
                ["make", "check-helm"], cwd=root, capture_output=True, text=True, check=False
            )
            self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stdout + ok_proc.stderr)

            # Broken template makes check-helm fail.
            (chart_dir / "templates" / "cm.yaml").write_text(
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Values.unclosed\n",
                encoding="utf-8",
            )
            bad_proc = subprocess.run(
                ["make", "check-helm"], cwd=root, capture_output=True, text=True, check=False
            )
            self.assertNotEqual(bad_proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
