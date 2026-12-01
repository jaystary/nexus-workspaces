#!/usr/bin/env python3
# Feature: WS0b
"""Planted-violation test suite for repository rule guards, clippy, and cargo-deny."""

from __future__ import annotations

from datetime import date
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import check_rules

REPO_ROOT = Path(__file__).resolve().parents[2]
TEST_TODAY = date(2026, 11, 23)


def _create_clean_repo(base: Path) -> Path:
    """Creates a self-contained synthetic valid repository layout for isolated rule tests."""
    (base / "rust-toolchain.toml").write_text(
        '[toolchain]\nchannel = "1.99.1"\nprofile = "minimal"\ncomponents = ["rustfmt", "clippy"]\n',
        encoding="utf-8",
    )
    shutil.copy2(REPO_ROOT / "deny.toml", base / "deny.toml")
    shutil.copy2(REPO_ROOT / "Makefile", base / "Makefile")
    shutil.copy2(REPO_ROOT / "SPEC.md", base / "SPEC.md")
    (base / "docs" / "guide").mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / "docs" / "guide" / "testing.md", base / "docs" / "guide" / "testing.md")
    deny_ver: str | None = None
    helm_ver: str | None = None
    kani_ver: str | None = None
    buildx_ver: str | None = None
    buildkit_img: str | None = None
    for line in (REPO_ROOT / "Makefile").read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        m = check_rules.MAKEFILE_DENY_VERSION_RE.match(stripped)
        if m:
            deny_ver = m.group(1)
        mh = check_rules.MAKEFILE_HELM_VERSION_RE.match(stripped)
        if mh:
            helm_ver = mh.group(1)
        mk = check_rules.MAKEFILE_KANI_VERSION_RE.match(stripped)
        if mk:
            kani_ver = mk.group(1)
        mb = check_rules.MAKEFILE_BUILDX_VERSION_RE.match(stripped)
        if mb:
            buildx_ver = mb.group(1)
        mbk = check_rules.MAKEFILE_BUILDKIT_IMAGE_RE.match(stripped)
        if mbk:
            buildkit_img = mbk.group(1)
    if (
        deny_ver is None
        or helm_ver is None
        or kani_ver is None
        or buildx_ver is None
        or buildkit_img is None
        or not buildkit_img.startswith("docker.io/moby/buildkit:")
    ):
        raise AssertionError(
            "Makefile must declare DENY_VERSION, HELM_VERSION, KANI_VERSION, BUILDX_VERSION, and BUILDKIT_IMAGE"
        )
    buildkit_pin = buildkit_img.removeprefix("docker.io/moby/buildkit:")

    (base / "deps.txt").write_text(
        "# Feature: WS0b\n"
        "toolchain | rust | 1.99.1 | 2026-10-16 | 122310 | rust-lang (org) | Apache-2.0 OR MIT | pass | https://github.com/rust-lang/rust/releases/tag/1.99.1\n"
        f"tool | cargo-deny | {deny_ver} | 2026-07-09 | 2505 | EmbarkStudios (org) | Apache-2.0 OR MIT | pass | https://github.com/EmbarkStudios/cargo-deny/releases/tag/{deny_ver}\n"
        f"tool | helm | {helm_ver} | 2026-10-15 | 30468 | helm (org) | Apache-2.0 | pass | https://github.com/helm/helm/releases/tag/v{helm_ver}\n"
        f"tool | kani-verifier | {kani_ver} | 2026-09-16 | 3772 | model-checking (org) | Apache-2.0 OR MIT | pass | https://github.com/model-checking/kani/releases/tag/kani-{kani_ver}\n"
        f"tool | buildx | {buildx_ver} | 2026-11-11 | 4552 | docker (org) | Apache-2.0 | pass | https://github.com/docker/buildx/releases/tag/v{buildx_ver}\n"
        f"image | docker.io/moby/buildkit | {buildkit_pin} | 2026-11-11 | 10443 | moby (org) | Apache-2.0 | pass | https://github.com/moby/buildkit/releases/tag/v0.35.0\n"
        "tool | pyyaml | 6.0.1 | 2023-07-17 | 2985 | yaml (org) | MIT | pass | https://github.com/yaml/pyyaml/releases/tag/6.0.1\n"
        "tool | jsonschema | 4.10.3 | 2022-08-18 | 4998 | python-jsonschema (org) | MIT | pass | https://github.com/python-jsonschema/jsonschema/releases/tag/v4.10.3\n"
        "tool | rustup | 1.26.0 | 2023-04-25 | 7137 | rust-lang (org) | Apache-2.0 OR MIT | pass | https://github.com/rust-lang/rustup/releases/tag/1.26.0\n"
        "host-pkg | build-essential | 12.10ubuntu1 | 2023-06-30 | 0 | Ubuntu Developers (org) | GPL-2.0-or-later | exception:build-host | https://packages.ubuntu.com/noble/build-essential\n"
        "host-pkg | make | 4.3-4.1build2 | 2024-04-08 | 0 | GNU / Ubuntu Developers (org) | GPL-3.0-or-later | exception:build-host | https://packages.ubuntu.com/noble/make\n"
        "action | actions/checkout | 3d3c42e5aac5ba805825da76410c181273ba90b1 | 2026-07-20 | 9038 | actions (org) | MIT | pass | https://github.com/actions/checkout/releases/tag/v7.0.1\n",
        encoding="utf-8",
    )
    wf = base / ".github" / "workflows" / "pre-ci.yml"
    wf.parent.mkdir(parents=True, exist_ok=True)
    wf.write_text(
        "# Feature: WS0b\n"
        "name: pre-ci\n"
        "on: [pull_request]\n"
        "jobs:\n"
        "  pre-ci:\n"
        "    runs-on: nexus-workspaces-runner\n"
        "    steps:\n"
        "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n",
        encoding="utf-8",
    )
    ctrl = base / "controller"
    (ctrl / "crates" / "sample-crate" / "src").mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / "controller" / "clippy.toml", ctrl / "clippy.toml")
    (ctrl / "Cargo.toml").write_text(
        _rewrite_workspace_manifest_for_plant(
            (REPO_ROOT / "controller" / "Cargo.toml").read_text(encoding="utf-8"),
            member="crates/sample-crate",
        ),
        encoding="utf-8",
    )
    (ctrl / "Cargo.lock").write_text(
        "# This file is automatically @generated by Cargo.\n"
        "version = 4\n\n"
        "[[package]]\n"
        'name = "sample-crate"\n'
        'version = "0.0.0"\n',
        encoding="utf-8",
    )
    (ctrl / "crates" / "sample-crate" / "Cargo.toml").write_text(
        "[package]\n"
        'name = "sample-crate"\n'
        "edition.workspace = true\n"
        "rust-version.workspace = true\n"
        "version.workspace = true\n"
        "publish.workspace = true\n\n"
        "[lints]\n"
        "workspace = true\n",
        encoding="utf-8",
    )
    (ctrl / "crates" / "sample-crate" / "src" / "lib.rs").write_text(
        "//! Feature: WS0b\n\n"
        "pub fn double(value: u32) -> Option<u32> {\n"
        "    value.checked_mul(2)\n"
        "}\n\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    use super::*;\n\n"
        "    #[test]\n"
        "    fn allows_unwrap_in_tests() {\n"
        "        let out = double(2).unwrap();\n"
        "        assert_eq!(out, 4);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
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
    shutil.copy2(
        REPO_ROOT / "fixtures" / "nordwerk" / "names.txt",
        base / "fixtures" / "nordwerk" / "names.txt",
    )
    shutil.copy2(
        REPO_ROOT / "fixtures" / "suedlicht" / "names.txt",
        base / "fixtures" / "suedlicht" / "names.txt",
    )
    return base


def _rewrite_workspace_manifest_for_plant(manifest_text: str, member: str) -> str:
    """Reuses real workspace lints/profile while isolating members and dropping workspace deps."""
    out_lines: list[str] = []
    skipping_ws_deps = False
    for line in manifest_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            skipping_ws_deps = stripped == "[workspace.dependencies]" or stripped.startswith(
                "[workspace.dependencies."
            )
        if skipping_ws_deps:
            continue
        if re.match(r"^members\s*=", stripped):
            out_lines.append(f'members = ["{member}"]')
        else:
            out_lines.append(line)
    return "\n".join(out_lines) + "\n"


def _create_clippy_plant(base: Path) -> Path:
    """Creates an isolated zero-dependency workspace inheriting the real controller lint policy."""
    shutil.copy2(REPO_ROOT / "rust-toolchain.toml", base / "rust-toolchain.toml")
    ctrl = base / "controller"
    (ctrl / "crates" / "plant" / "src").mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / "controller" / "clippy.toml", ctrl / "clippy.toml")
    (ctrl / "Cargo.toml").write_text(
        _rewrite_workspace_manifest_for_plant(
            (REPO_ROOT / "controller" / "Cargo.toml").read_text(encoding="utf-8"),
            member="crates/plant",
        ),
        encoding="utf-8",
    )
    (ctrl / "crates" / "plant" / "Cargo.toml").write_text(
        "[package]\n"
        'name = "plant"\n'
        "edition.workspace = true\n"
        "rust-version.workspace = true\n"
        "version.workspace = true\n"
        "publish.workspace = true\n\n"
        "[lints]\n"
        "workspace = true\n",
        encoding="utf-8",
    )
    (ctrl / "crates" / "plant" / "src" / "lib.rs").write_text(
        "//! Feature: WS0b\n\n"
        "pub fn double(value: u32) -> Option<u32> {\n"
        "    value.checked_mul(2)\n"
        "}\n\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    use super::*;\n\n"
        "    #[test]\n"
        "    fn allows_unwrap_in_tests() {\n"
        "        assert_eq!(double(2).unwrap(), 4);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "cargo",
            "generate-lockfile",
            "--offline",
            "--manifest-path",
            str(ctrl / "Cargo.toml"),
        ],
        cwd=base,
        check=True,
        capture_output=True,
        text=True,
    )
    return base


def _run_clippy(root: Path) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "CLIPPY_CONF_DIR": str(root / "controller")}
    return subprocess.run(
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


class RepositoryChecksTest(unittest.TestCase):
    def test_clean_temp_repo_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertEqual(findings, [], msg="\n".join(f.format() for f in findings))

    def test_planted_w7_name_in_chart_template_fails(self) -> None:
        for planted in ("stream-nordwerk", "factory-suedlicht", "stream-lagerplanung"):
            with self.subTest(planted=planted), tempfile.TemporaryDirectory() as tmp:
                root = _create_clean_repo(Path(tmp))
                tpl = root / "charts" / "boundary" / "templates" / "namespace.yaml"
                tpl.write_text(
                    f"{{- /* Feature: WS1c */ -}}\nmetadata:\n  name: {planted}\n",
                    encoding="utf-8",
                )
                findings = check_rules.run_all_checks(root, today=TEST_TODAY)
                self.assertIn("W7_FORBIDDEN_NAME", {f.code for f in findings})

    def test_planted_w7_legacy_name_in_controller_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            rs = root / "controller" / "crates" / "sample-crate" / "src" / "lib.rs"
            original = rs.read_text(encoding="utf-8")
            rs.write_text(
                original.replace(
                    "#[cfg(test)]",
                    'pub const LEGACY_CELL: &str = "bau-eu-central-1";\n\n#[cfg(test)]',
                    1,
                ),
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("W7_FORBIDDEN_NAME", {f.code for f in findings})

    def test_w7_exempts_chart_and_rust_test_locations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            # charts/tests/
            chart_test = root / "charts" / "tests" / "test_w7.py"
            chart_test.parent.mkdir(parents=True, exist_ok=True)
            chart_test.write_text(
                "# Feature: WS1c. W7 disjoint fixture test.\n"
                'FIXTURES = ("fixtures/nordwerk", "fixtures/suedlicht")\n',
                encoding="utf-8",
            )
            # charts/<chart>/tests/ and charts/<chart>/ci/
            helm_ut = root / "charts" / "boundary" / "tests" / "w7_test.yaml"
            helm_ut.parent.mkdir(parents=True, exist_ok=True)
            helm_ut.write_text(
                "# Feature: WS1c\nvalues:\n  installation: nordwerk\n", encoding="utf-8"
            )
            helm_ci = root / "charts" / "boundary" / "ci" / "suedlicht-values.yaml"
            helm_ci.parent.mkdir(parents=True, exist_ok=True)
            helm_ci.write_text(
                "# Feature: WS1c\ninstallation:\n  name: suedlicht\n", encoding="utf-8"
            )
            # controller/crates/*/tests/
            ctrl_test = root / "controller" / "crates" / "sample-crate" / "tests" / "fixtures.rs"
            ctrl_test.parent.mkdir(parents=True, exist_ok=True)
            ctrl_test.write_text(
                "//! Feature: WS0b\n"
                '#[test]\nfn loads_fixtures() { let _ = ("nordwerk", "suedlicht"); }\n',
                encoding="utf-8",
            )
            # harness/tests/
            harness_test = root / "harness" / "tests" / "test_w7_fixture_ref.py"
            harness_test.parent.mkdir(parents=True, exist_ok=True)
            harness_test.write_text(
                "# Feature: WS2a\nFIXTURES = ('nordwerk', 'suedlicht')\n",
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertEqual(findings, [], msg="\n".join(f.format() for f in findings))

    def test_w7_scans_harness_probes_and_non_test_harness_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            probe = root / "harness" / "probes" / "snapshots" / "planted_probe.py"
            probe.parent.mkdir(parents=True, exist_ok=True)
            probe.write_text(
                '# Feature: WS9\nFIXTURE = "nordwerk"\nSTREAM = "versand"\n',
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            w7_hits = [f for f in findings if f.code == "W7_FORBIDDEN_NAME"]
            self.assertTrue(
                any("harness/probes/snapshots/planted_probe.py" in f.path for f in w7_hits),
                msg=f"expected W7_FORBIDDEN_NAME in harness/probes, got: {findings}",
            )

    def test_w7_rejects_inline_cfg_test_fixture_names_and_loads_names_files_dynamically(
        self,
    ) -> None:
        # Inline #[cfg(test)] inside src/ is NOT exempt (fixture names must live under crates/*/tests/).
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            rs = root / "controller" / "crates" / "sample-crate" / "src" / "lib.rs"
            rs.write_text(
                rs.read_text(encoding="utf-8").replace(
                    "assert_eq!(out, 4);",
                    "let _open = '{';\n        let _ = \"nordwerk\";\n        assert_eq!(out, 4);",
                    1,
                ),
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("W7_FORBIDDEN_NAME", {f.code for f in findings})

        # Adding a new fixture directory with names.txt dynamically adds its names to the W7 deny regex.
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            custom_dir = root / "fixtures" / "alpenbau"
            custom_dir.mkdir(parents=True, exist_ok=True)
            # Missing names.txt must fail closed.
            missing_findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("W7_NAMES_FILE_MISSING", {f.code for f in missing_findings})

            (custom_dir / "names.txt").write_text(
                "# Feature: WS1b\nalpenbau\nalpen-stream-custom\n",
                encoding="utf-8",
            )
            self.assertEqual(check_rules.run_all_checks(root, today=TEST_TODAY), [])

            # Adding a stream file not listed in names.txt fails with W7_NAMES_FILE_INCOMPLETE.
            (custom_dir / "streams").mkdir(parents=True, exist_ok=True)
            (custom_dir / "streams" / "unlisted-stream.yaml").write_text(
                "schema: workspaces/v1\n", encoding="utf-8"
            )
            incomplete = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("W7_NAMES_FILE_INCOMPLETE", {f.code for f in incomplete})
            (custom_dir / "names.txt").write_text(
                "# Feature: WS1b\nalpenbau\nalpen-stream-custom\nunlisted-stream\n",
                encoding="utf-8",
            )
            self.assertEqual(check_rules.run_all_checks(root, today=TEST_TODAY), [])

            # Broken YAML inside a fixture directory fails closed instead of silently skipping completeness.
            (custom_dir / "installation.yaml").write_text("installation: [unclosed\n", encoding="utf-8")
            bad_yaml = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("W7_FIXTURE_YAML_INVALID", {f.code for f in bad_yaml})
            (custom_dir / "installation.yaml").unlink()

            tpl = root / "charts" / "boundary" / "templates" / "cm.yaml"
            tpl.write_text(
                "{{- /* Feature: WS1c */ -}}\nmetadata:\n  name: alpen-stream-custom\n",
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("W7_FORBIDDEN_NAME", {f.code for f in findings})

    def test_planted_unpinned_dependency_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            cargo = root / "controller" / "crates" / "sample-crate" / "Cargo.toml"
            cargo.write_text(
                cargo.read_text(encoding="utf-8") + '\n[dependencies]\nserde = "1.0.210"\n',
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("DEP_NOT_PINNED", {f.code for f in findings})

    def test_planted_unpinned_and_unlisted_chart_dependencies_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            chart_yaml = root / "charts" / "boundary" / "Chart.yaml"
            chart_yaml.write_text(
                "# Feature: WS1c\n"
                "apiVersion: v2\n"
                "name: boundary\n"
                "version: 0.1.0\n"
                "dependencies:\n"
                "  - name: vcluster\n"
                '    version: "^0.37.0"\n'
                '    repository: "https://charts.example.invalid"\n',
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("DEP_NOT_PINNED", {f.code for f in findings})

            chart_yaml.write_text(
                "# Feature: WS1c\n"
                "apiVersion: v2\n"
                "name: boundary\n"
                "version: 0.1.0\n"
                "dependencies:\n"
                "  - name: vcluster\n"
                '    version: "0.37.7"\n'
                '    repository: "https://charts.example.invalid"\n',
                encoding="utf-8",
            )
            findings_unlisted = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("DEP_UNLISTED", {f.code for f in findings_unlisted})

    def test_planted_unlisted_pinned_dependency_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            cargo = root / "controller" / "crates" / "sample-crate" / "Cargo.toml"
            cargo.write_text(
                cargo.read_text(encoding="utf-8") + '\n[dependencies]\nserde = "=1.0.210"\n',
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("DEP_UNLISTED", {f.code for f in findings})

    def test_planted_model_client_crate_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            cargo = root / "controller" / "crates" / "sample-crate" / "Cargo.toml"
            cargo.write_text(
                cargo.read_text(encoding="utf-8") + '\n[dependencies]\nasync-openai = "=0.25.0"\n',
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("DEP_MODEL_CLIENT", {f.code for f in findings})

    def test_planted_missing_and_unknown_feature_ids_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            rs = root / "controller" / "crates" / "sample-crate" / "src" / "extra.rs"
            rs.write_text("pub fn helper() -> u32 { 1 }\n", encoding="utf-8")
            bad_rs = root / "controller" / "crates" / "sample-crate" / "src" / "bad.rs"
            bad_rs.write_text("//! Feature: WS99z\npub fn helper() -> u32 { 2 }\n", encoding="utf-8")
            script = root / "tools" / "sample" / "run.sh"
            script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            harness_py = root / "harness" / "preflight.py"
            harness_py.write_text("print('ok')\n", encoding="utf-8")
            described_py = root / "harness" / "good.py"
            described_py.write_text(
                "# Feature: WS0c. Host preflight helper.\nprint('ok')\n", encoding="utf-8"
            )
            # Crate integration test, build.rs, and chart files are also covered.
            it_dir = root / "controller" / "crates" / "sample-crate" / "tests"
            it_dir.mkdir(parents=True, exist_ok=True)
            (it_dir / "missing_it.rs").write_text("#[test]\nfn it() {}\n", encoding="utf-8")
            (it_dir / "bad_it.rs").write_text(
                "//! Feature: WS99z\n#[test]\nfn it() {}\n", encoding="utf-8"
            )
            (root / "controller" / "crates" / "sample-crate" / "build.rs").write_text(
                "fn main() {}\n", encoding="utf-8"
            )
            (root / "charts" / "boundary" / "Chart.yaml").write_text(
                "apiVersion: v2\nname: boundary\nversion: 0.1.0\n", encoding="utf-8"
            )
            (root / "charts" / "boundary" / "templates" / "missing.yaml").write_text(
                "apiVersion: v1\nkind: ConfigMap\n", encoding="utf-8"
            )
            (root / "charts" / "boundary" / "templates" / "bad.tpl").write_text(
                "{{/* Feature: WS99z */}}\n", encoding="utf-8"
            )
            (root / "charts" / "boundary" / "templates" / "good_multiline.yaml").write_text(
                "{{- /*\nFeature: WS3a\nMultiline chart header.\n*/ -}}\napiVersion: v1\n",
                encoding="utf-8",
            )

            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            by_path = {(f.path, f.code) for f in findings}
            self.assertIn(
                ("controller/crates/sample-crate/src/extra.rs", "FEATURE_ID_MISSING"),
                by_path,
            )
            self.assertIn(
                ("controller/crates/sample-crate/src/bad.rs", "FEATURE_ID_UNKNOWN"),
                by_path,
            )
            self.assertIn(
                ("controller/crates/sample-crate/tests/missing_it.rs", "FEATURE_ID_MISSING"),
                by_path,
            )
            self.assertIn(
                ("controller/crates/sample-crate/tests/bad_it.rs", "FEATURE_ID_UNKNOWN"),
                by_path,
            )
            self.assertIn(
                ("controller/crates/sample-crate/build.rs", "FEATURE_ID_MISSING"),
                by_path,
            )
            self.assertIn(("charts/boundary/Chart.yaml", "FEATURE_ID_MISSING"), by_path)
            self.assertIn(
                ("charts/boundary/templates/missing.yaml", "FEATURE_ID_MISSING"), by_path
            )
            self.assertIn(("charts/boundary/templates/bad.tpl", "FEATURE_ID_UNKNOWN"), by_path)
            self.assertIn(("tools/sample/run.sh", "FEATURE_ID_MISSING"), by_path)
            self.assertIn(("harness/preflight.py", "FEATURE_ID_MISSING"), by_path)
            self.assertNotIn("harness/good.py", {f.path for f in findings})
            self.assertNotIn(
                "charts/boundary/templates/good_multiline.yaml", {f.path for f in findings}
            )

    def test_feature_ids_read_exclusively_from_spec_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            # Removing WS0b from SPEC.md's table makes src/lib.rs (`WS0b`) fail (no hardcoded fallback).
            spec_path = root / "SPEC.md"
            spec_path.write_text(
                "| ID | Package | Part | Depends on | Acceptance proof |\n"
                "|---|---|---|---|---|\n"
                "| `WS-INT-0` | Integration review fixes | 6 | — | proof |\n",
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn(
                ("controller/crates/sample-crate/src/lib.rs", "FEATURE_ID_UNKNOWN"),
                {(f.path, f.code) for f in findings},
            )

            # Updating src/lib.rs to the SPEC.md table's WS-INT-0 passes cleanly.
            rs = root / "controller" / "crates" / "sample-crate" / "src" / "lib.rs"
            rs.write_text(
                rs.read_text(encoding="utf-8").replace("WS0b", "WS-INT-0", 1),
                encoding="utf-8",
            )
            self.assertEqual(check_rules.run_all_checks(root, today=TEST_TODAY), [])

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
                re.sub(
                    r"(export\s+DENY_VERSION\s*=\s*)\S+",
                    r"\g<1>0.19.0",
                    mk.read_text(encoding="utf-8"),
                    count=1,
                ),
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

    def test_spdx_license_expression_handling(self) -> None:
        self.assertFalse(check_rules.license_is_forbidden("Apache-2.0 OR MIT"))
        self.assertFalse(check_rules.license_is_forbidden("BSL-1.0"))
        self.assertFalse(check_rules.license_is_forbidden("Apache-2.0 OR LGPL-2.1-only"))
        self.assertTrue(check_rules.license_is_forbidden("GPL-3.0-only"))
        self.assertTrue(check_rules.license_is_forbidden("BUSL-1.1"))
        self.assertTrue(check_rules.license_is_forbidden("SSPL-1.0"))
        self.assertTrue(check_rules.license_is_forbidden("MIT AND GPL-3.0-only"))
        self.assertTrue(check_rules.license_is_forbidden("(MIT OR Apache-2.0) AND AGPL-3.0-only"))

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

    def test_planted_unpinned_workflow_action_and_reusable_workflow_fail(self) -> None:
        for uses_block in (
            "    runs-on: nexus-workspaces-runner\n    steps:\n      - uses: actions/checkout@v7\n",
            "    runs-on: nexus-workspaces-runner\n    steps:\n      - uses: docker://alpine:latest\n",
            "    uses: org/repo/.github/workflows/shared.yml@main\n",
        ):
            with self.subTest(uses_block=uses_block), tempfile.TemporaryDirectory() as tmp:
                root = _create_clean_repo(Path(tmp))
                wf = root / ".github" / "workflows" / "extra.yml"
                wf.write_text(
                    f"name: extra\non: [push]\njobs:\n  test:\n{uses_block}",
                    encoding="utf-8",
                )
                findings = check_rules.run_all_checks(root, today=TEST_TODAY)
                self.assertIn("WORKFLOW_ACTION_UNPINNED", {f.code for f in findings})

    def test_planted_unpinned_apt_install_and_dep_mismatch_in_workflow_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            wf = root / ".github" / "workflows" / "pre-ci.yml"
            wf.write_text(
                "# Feature: WS0b\n"
                "name: pre-ci\n"
                "on: [pull_request]\n"
                "jobs:\n"
                "  pre-ci:\n"
                "    runs-on: nexus-workspaces-runner\n"
                "    steps:\n"
                "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
                "      - run: |\n"
                "          sudo apt-get install -y --no-install-recommends \\\n"
                "            python3-yaml \\\n"
                "            make=4.3-4.1build2\n",
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("WORKFLOW_APT_UNPINNED", {f.code for f in findings})

            # Exact version pin matching deps.txt passes.
            wf.write_text(
                wf.read_text(encoding="utf-8").replace(
                    "python3-yaml \\", "python3-yaml=6.0.1-2build2 \\"
                ),
                encoding="utf-8",
            )
            self.assertEqual(check_rules.run_all_checks(root, today=TEST_TODAY), [])

            # Version pin differing from deps.txt fails.
            wf.write_text(
                wf.read_text(encoding="utf-8").replace(
                    "python3-yaml=6.0.1-2build2", "python3-yaml=6.0.2-1"
                ),
                encoding="utf-8",
            )
            mismatch_findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("DEP_PIN_MISMATCH", {f.code for f in mismatch_findings})

            # Unmapped apt package (even with =version) fails with DEP_UNLISTED.
            wf.write_text(
                wf.read_text(encoding="utf-8").replace(
                    "python3-yaml=6.0.2-1", "jq=1.7.1-3build1"
                ),
                encoding="utf-8",
            )
            unlisted_findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("DEP_UNLISTED", {f.code for f in unlisted_findings})

            # apt-get with value-taking flags before `install` (-o / -t) must still be caught.
            wf.write_text(
                "# Feature: WS0b\n"
                "name: pre-ci\n"
                "on: [pull_request]\n"
                "jobs:\n"
                "  pre-ci:\n"
                "    runs-on: nexus-workspaces-runner\n"
                "    steps:\n"
                "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
                "      - run: |\n"
                "          sudo apt-get -o Acquire::Retries=3 -t noble-backports install -y jq\n",
                encoding="utf-8",
            )
            bypass_findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("WORKFLOW_APT_UNPINNED", {f.code for f in bypass_findings})

    def test_workflow_installer_guard_catches_basenames_shell_wrappers_unvetted_installers_and_wildcards(
        self,
    ) -> None:
        cases: list[tuple[str, str]] = [
            ("/usr/bin/apt-get install -y jq", "WORKFLOW_APT_UNPINNED"),
            ("/sbin/apt install -y jq", "WORKFLOW_APT_UNPINNED"),
            ("sh -c 'apt-get install jq'", "WORKFLOW_APT_UNPINNED"),
            ('bash -lc "/usr/bin/apt-get install -y jq"', "WORKFLOW_APT_UNPINNED"),
            ("bash -euo pipefail -c 'apt-get install jq'", "WORKFLOW_APT_UNPINNED"),
            ("bash -c -- 'apt-get install jq'", "WORKFLOW_APT_UNPINNED"),
            ("sh -c -e 'pip install foo'", "WORKFLOW_UNVETTED_INSTALLER"),
            ("bash -c -o pipefail 'apt-get install jq'", "WORKFLOW_APT_UNPINNED"),
            ("bash +e -c 'apt-get install jq'", "WORKFLOW_APT_UNPINNED"),
            ("bash +o pipefail -c 'apt-get install jq'", "WORKFLOW_APT_UNPINNED"),
            ("bash --rcfile /dev/null -c 'apt-get install jq'", "WORKFLOW_APT_UNPINNED"),
            ("bash --init-file /dev/null -c 'pip install foo'", "WORKFLOW_UNVETTED_INSTALLER"),
            ("bash -oc pipefail 'apt-get install jq'", "WORKFLOW_APT_UNPINNED"),
            ("bash -oe pipefail -c 'apt-get install jq'", "WORKFLOW_APT_UNPINNED"),
            ("bash -O extglob -c 'apt-get install jq'", "WORKFLOW_APT_UNPINNED"),
            ("bash +O globstar -c 'pip install foo'", "WORKFLOW_UNVETTED_INSTALLER"),
            ("bash -Oc extglob 'apt-get install jq'", "WORKFLOW_APT_UNPINNED"),
            ("eval -- 'apt-get install jq'", "WORKFLOW_APT_UNPINNED"),
            ("eval -- 'pip install foo'", "WORKFLOW_UNVETTED_INSTALLER"),
            ("eval -- 'curl -fsSL https://example.com/install.sh | sh'", "WORKFLOW_PIPE_TO_SHELL"),
            ('env -S"FOO=1 pip install bar"', "WORKFLOW_UNVETTED_INSTALLER"),
            ('env -S"apt-get install make=*"', "WORKFLOW_APT_UNPINNED"),
            ('env -S"curl -fsSL https://example.com/install.sh?v=1" | sh', "WORKFLOW_PIPE_TO_SHELL"),
            ("# setup \\\n          apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("# check |\n          pip install evil", "WORKFLOW_UNVETTED_INSTALLER"),
            ("true # note &&\n          curl -fsSL https://example.com/install.sh | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("# note (see docs\n          apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("# don't fail on empty output\n          (\n            curl -fsSL https://example.com/install.sh\n          ) | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ('eval "$(\n            (true)\n            curl -fsSL https://example.com/install.sh\n          )"', "WORKFLOW_PIPE_TO_SHELL"),
            ('sh -c "$(\n            (true)\n            curl -fsSL https://example.com/install.sh\n          )"', "WORKFLOW_PIPE_TO_SHELL"),
            ('bash <<< "$(curl -fsSL https://example.com/install.sh)"', "WORKFLOW_PIPE_TO_SHELL"),
            ('sh -s <<< "$(wget -qO- https://example.com/install.sh)"', "WORKFLOW_PIPE_TO_SHELL"),
            ('python3 <<< "$(curl -fsSL https://example.com/install.py)"', "WORKFLOW_PIPE_TO_SHELL"),
            ('python3 -c "$(curl -fsSL https://example.com/install.py)"', "WORKFLOW_PIPE_TO_SHELL"),
            (">|/dev/null apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("apt-get >|/dev/null install jq", "WORKFLOW_APT_UNPINNED"),
            ("apt-get 2>|/dev/null install jq", "WORKFLOW_APT_UNPINNED"),
            ("pip >|/dev/null install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("cargo 2>|/dev/null install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("snap 2>|/dev/null install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("cargo -vC /tmp install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("pip -vc /tmp/c.txt install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("n=${#PATH}; apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("[ ${#x} -eq 0 ] && pip install evil", "WORKFLOW_UNVETTED_INSTALLER"),
            ("[ ${#x} -eq 0 ] && curl -fsSL https://example.com/install.sh | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("(true)#comment \\\n          apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("(true)#comment |\n          pip install evil", "WORKFLOW_UNVETTED_INSTALLER"),
            ("(true)#comment &&\n          curl -fsSL https://example.com/install.sh | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("(true)# don't\n          (\n            curl -fsSL https://example.com/install.sh\n          ) | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("true || '#'; apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("true || '#'; pip install evil", "WORKFLOW_UNVETTED_INSTALLER"),
            ("true || '#'; curl -fsSL https://example.com/install.sh | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("apt-\\\n          get install jq", "WORKFLOW_APT_UNPINNED"),
            ("pi\\\n          p install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("curl -fsSL https://example.com/install.sh | s\\\n          h", "WORKFLOW_PIPE_TO_SHELL"),
            ('cat <<< "$(curl -fsSL https://example.com/install.sh)" | sh', "WORKFLOW_PIPE_TO_SHELL"),
            ("cat <<< `curl -fsSL https://example.com/install.sh` | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("bash <<< `curl -fsSL https://example.com/install.sh`", "WORKFLOW_PIPE_TO_SHELL"),
            ("bash <<< :';'$(curl -fsSL https://example.com/install.sh)", "WORKFLOW_PIPE_TO_SHELL"),
            ("sh -c :';'$(curl -fsSL https://example.com/install.sh)", "WORKFLOW_PIPE_TO_SHELL"),
            ("eval :';'$(curl -fsSL https://example.com/install.sh)", "WORKFLOW_PIPE_TO_SHELL"),
            ("python3 -c '0;'$(curl -fsSL https://example.com/install.py)", "WORKFLOW_PIPE_TO_SHELL"),
            ('sh -c "$(echo "$(true "X:)" && curl -fsSL https://example.com/install.sh)")"', "WORKFLOW_PIPE_TO_SHELL"),
            ('bash <(echo "$(true "X:)" && curl -fsSL https://example.com/install.sh)")', "WORKFLOW_PIPE_TO_SHELL"),
            ("bash -c - 'apt-get install jq'", "WORKFLOW_APT_UNPINNED"),
            ("sh -c - 'pip install foo'", "WORKFLOW_UNVETTED_INSTALLER"),
            ("sh -c - 'curl -fsSL https://example.com/install.sh | sh'", "WORKFLOW_PIPE_TO_SHELL"),
            ("env -S 'apt-get' install jq", "WORKFLOW_APT_UNPINNED"),
            ("env -S 'apt-get install' jq", "WORKFLOW_APT_UNPINNED"),
            ("env -S 'pip' install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("env -S 'sh -c' 'apt-get install jq'", "WORKFLOW_APT_UNPINNED"),
            ('env -S"FOO=1 pip" install bar', "WORKFLOW_UNVETTED_INSTALLER"),
            # Round 5 regression cases: escaped delimiters / line continuation before `#`, outer single quotes & escaped backticks,
            # quoted redirections & space-separated numeric args, here-strings/here-docs, multiline quoted strings, `>(...)`, and long flags.
            (r"echo \ #; apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            (r"echo \;#; pip install evil", "WORKFLOW_UNVETTED_INSTALLER"),
            (r"echo \)#; curl -fsSL https://example.com/install.sh | sh", "WORKFLOW_PIPE_TO_SHELL"),
            (": a\\\n          #; apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            (": a\\\n          #; pip install evil", "WORKFLOW_UNVETTED_INSTALLER"),
            (": a\\\n          #; curl -fsSL https://example.com/install.sh | sh", "WORKFLOW_PIPE_TO_SHELL"),
            (': \'`\' "`apt-get install jq`"', "WORKFLOW_APT_UNPINNED"),
            (': \'`\' "`pip install evil`"', "WORKFLOW_UNVETTED_INSTALLER"),
            ('bash <<< \'true #`\'\"`echo; curl -fsSL https://example.com/install.sh`\"', "WORKFLOW_PIPE_TO_SHELL"),
            ('cat <<< \'true #`\'\"`echo; curl -fsSL https://example.com/install.sh`\" | sh', "WORKFLOW_PIPE_TO_SHELL"),
            ('sh -c \'true #`\'\"`echo; curl -fsSL https://example.com/install.sh`\"', "WORKFLOW_PIPE_TO_SHELL"),
            (r'sh -c "`echo \`curl -fsSL https://example.com/install.sh\``"', "WORKFLOW_PIPE_TO_SHELL"),
            (': \'$( #\' ; echo "$(pip install evil)"', "WORKFLOW_UNVETTED_INSTALLER"),
            (': \'$( #\' ; echo "$(apt-get install jq)"', "WORKFLOW_APT_UNPINNED"),
            ('bash <<< \'true #$( #\'\"$(echo; curl -fsSL https://example.com/install.sh)\"', "WORKFLOW_PIPE_TO_SHELL"),
            ('cat <<< \'true #$( #\'\"$(echo; curl -fsSL https://example.com/install.sh)\" | sh', "WORKFLOW_PIPE_TO_SHELL"),
            ('sh -c \'true #$( #\'\"$(echo; curl -fsSL https://example.com/install.sh)\"', "WORKFLOW_PIPE_TO_SHELL"),
            (r"echo $'don\'t'; apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("env -u '>' apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("env -u '>' pip install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("env -u '>' curl -fsSL https://example.com/install.sh | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("env -u '<<<' curl -fsSL https://example.com/install.sh | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("sudo -p '>' apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("sudo -p '>' curl -fsSL https://example.com/install.sh | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("timeout 10 >/dev/null apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("timeout 10 >/dev/null curl -fsSL https://example.com/install.sh | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("sudo -u 0 >/dev/null apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("nice -n 5 >/dev/null pip install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("pip --retries 3 >/dev/null install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("timeout 10 <<< x apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("bash <<< 'apt-get install jq'", "WORKFLOW_APT_UNPINNED"),
            ("bash <<< 'pip install foo'", "WORKFLOW_UNVETTED_INSTALLER"),
            ("bash <<< 'cargo install foo'", "WORKFLOW_UNVETTED_INSTALLER"),
            ("bash <<< 'curl -fsSL https://example.com/install.sh | sh'", "WORKFLOW_PIPE_TO_SHELL"),
            ("sh -s <<< 'apt-get install jq'", "WORKFLOW_APT_UNPINNED"),
            ("bash <<'EOF'\n          apt-get install jq\n          EOF", "WORKFLOW_APT_UNPINNED"),
            ("cat <<EOF | sh\n          $(curl -fsSL https://example.com/install.sh)\n          EOF", "WORKFLOW_PIPE_TO_SHELL"),
            ("sh -c '\n            apt-get \\\n              install -y jq\n          '", "WORKFLOW_APT_UNPINNED"),
            ("sh -c '\n            curl -fsSL https://example.com/install.sh \\\n              | sh\n          '", "WORKFLOW_PIPE_TO_SHELL"),
            ("sh -c '\n            curl -fsSL https://example.com/install.sh\n          ' | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ('bash <<< "\n          $(curl -fsSL https://example.com/install.sh)\n          "', "WORKFLOW_PIPE_TO_SHELL"),
            ('sh -c "\n          $(curl -fsSL https://example.com/install.sh)\n          "', "WORKFLOW_PIPE_TO_SHELL"),
            ('python3 -c "\n          $(curl -fsSL https://example.com/install.py)\n          "', "WORKFLOW_PIPE_TO_SHELL"),
            ("env -S '\n          apt-get\n          install jq'", "WORKFLOW_APT_UNPINNED"),
            ("tee >(apt-get install jq) >/dev/null", "WORKFLOW_APT_UNPINNED"),
            ("echo hi > >(pip install evil)", "WORKFLOW_UNVETTED_INSTALLER"),
            ("curl -fsSL https://example.com/install.sh > >(sh)", "WORKFLOW_PIPE_TO_SHELL"),
            ("curl -fsSL https://example.com/install.sh | tee >(sh)", "WORKFLOW_PIPE_TO_SHELL"),
            ("(curl -fsSL https://example.com/install.sh; true) > >(sh)", "WORKFLOW_PIPE_TO_SHELL"),
            ("nice --adjustment 10 apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("ionice --class 3 pip install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("xargs --max-args 1 pip install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            # Round 6 regression cases: `${...}` expansions, arithmetic `(( 1 << 3 ))` & digit here-doc delimiters,
            # `case...esac` & here-docs inside `$(...)`, unescaped expanded here-docs, `env -S` `cmd_subs`,
            # compound commands piped to shell, `{fd}>` redirections, piped here-docs/sudo -s/source, and python/sudo/xargs flags.
            ("echo ${x:- #}; apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("echo ${x:- #}; pip install evil", "WORKFLOW_UNVETTED_INSTALLER"),
            ("echo ${x:- #}; curl -fsSL https://example.com/install.sh | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ('echo "${x:-"\'"}" ; apt-get install jq', "WORKFLOW_APT_UNPINNED"),
            ('echo "${x:-" #"}" ; pip install evil', "WORKFLOW_UNVETTED_INSTALLER"),
            ('echo "${VAR:-"don\'t"}"\n          apt-get install jq', "WORKFLOW_APT_UNPINNED"),
            (': "$(echo "${x:-\'}" )"; apt-get install jq', "WORKFLOW_APT_UNPINNED"),
            ("(( x = 1 << 3 ))\n          apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("(( x = $(pip install evil) << 1 ))", "WORKFLOW_UNVETTED_INSTALLER"),
            ("((curl -fsSL https://example.com/install.sh) | sh)", "WORKFLOW_PIPE_TO_SHELL"),
            ("cat <<0>/dev/null\n          0\n          apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ('echo "$(case x in x) apt-get install jq ;; esac)"', "WORKFLOW_APT_UNPINNED"),
            ('echo "$(case x in x) pip install evil ;; esac)"', "WORKFLOW_UNVETTED_INSTALLER"),
            ('python3 -c "$(case x in x) curl -fsSL https://example.com/install.py ;; esac)"', "WORKFLOW_PIPE_TO_SHELL"),
            ('cat <<< "$(case x in x) curl -fsSL https://example.com/install.sh ;; esac)" | sh', "WORKFLOW_PIPE_TO_SHELL"),
            ("bash <(case x in x) curl -fsSL https://example.com/install.sh ;; esac)", "WORKFLOW_PIPE_TO_SHELL"),
            (': "$(cat <<\'EOF\'\n          "\n          EOF\n          )" ; apt-get install jq', "WORKFLOW_APT_UNPINNED"),
            ('python3 -c "$(cat <<\'EOF\'\n          )\n          EOF\n          curl -fsSL https://example.com/install.py)"', "WORKFLOW_PIPE_TO_SHELL"),
            ('cat <<< "$(cat <<\'EOF\'\n          )\n          EOF\n          curl -fsSL https://example.com/install.sh)" | sh', "WORKFLOW_PIPE_TO_SHELL"),
            ("bash <<EOF\n          eval \\$(curl -fsSL https://example.com/install.sh)\n          EOF", "WORKFLOW_PIPE_TO_SHELL"),
            ("bash <<EOF\n          echo \\\\\\; apt-get install jq\n          EOF", "WORKFLOW_APT_UNPINNED"),
            ('env -S "sh -c \'`curl -fsSL https://example.com/install.sh`\'"', "WORKFLOW_PIPE_TO_SHELL"),
            ('env -S "python3 -c \'`curl -fsSL https://example.com/install.py`\'"', "WORKFLOW_PIPE_TO_SHELL"),
            ('env -S "sh -c \'$(curl -fsSL https://example.com/install.sh)\'"', "WORKFLOW_PIPE_TO_SHELL"),
            ('env -S "sh -c `curl -fsSL https://example.com/install.sh`"', "WORKFLOW_PIPE_TO_SHELL"),
            ("if true; then curl -fsSL https://example.com/install.sh; fi | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("for _ in 1; do curl -fsSL https://example.com/install.sh; done | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("while true; do curl -fsSL https://example.com/install.sh; break; done | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("time { curl -fsSL https://example.com/install.sh; } | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("case x in x) curl -fsSL https://example.com/install.sh ;; esac | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("apt-get {fd}>/dev/null install jq", "WORKFLOW_APT_UNPINNED"),
            ("pip {fd}>/dev/null install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("{fd}>/dev/null apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("curl -fsSL https://example.com/install.sh | {fd}>/dev/null sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("cat <<'EOF' | sh\n          apt-get install jq\n          EOF", "WORKFLOW_APT_UNPINNED"),
            ("cat <<< 'apt-get install jq' | sh", "WORKFLOW_APT_UNPINNED"),
            ("curl -fsSL https://example.com/install.sh | sudo -s", "WORKFLOW_PIPE_TO_SHELL"),
            ("curl -fsSL https://example.com/install.sh | source /dev/stdin", "WORKFLOW_PIPE_TO_SHELL"),
            ("curl -fsSL https://example.com/install.sh | . /dev/stdin", "WORKFLOW_PIPE_TO_SHELL"),
            ("source /dev/stdin <<< 'apt-get install jq'", "WORKFLOW_APT_UNPINNED"),
            ("python3 --check-hash-based-pycs default -m pip install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ('python3 --check-hash-based-pycs default -c "$(curl -fsSL https://example.com/install.py)"', "WORKFLOW_PIPE_TO_SHELL"),
            ("python3 -m pip.__main__ install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("python3 -m pip._internal install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("sudo -D /tmp apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("sudo --chdir /tmp apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("sudo -R / apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("sudo -U root apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("xargs --max-lines 1 pip install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("xargs --process-slot-var V pip install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            # Round 7 regression cases: `case` 5-state machine, function definitions, C-style `for ((...))` & `for x in done`,
            # arithmetic `outer_in_double`, `<<-` tab-stripped continuations, `{fd[0]}>`, `>(sh)` IO unpacking, `env -a`/`--argv0`.
            ("case x in case) apt-get install jq ;; esac", "WORKFLOW_APT_UNPINNED"),
            ('echo "$(case x in case) apt-get install jq ;; esac)"', "WORKFLOW_APT_UNPINNED"),
            ("case x in case) curl -fsSL https://example.com/install.sh | sh ;; esac", "WORKFLOW_PIPE_TO_SHELL"),
            ('echo "$(case x in (esac) apt-get install jq ;; esac)"', "WORKFLOW_APT_UNPINNED"),
            ('echo "$(case x in a|esac) apt-get install jq ;; esac)"', "WORKFLOW_APT_UNPINNED"),
            ("case x in a|esac) curl -fsSL https://example.com/install.sh ;; esac | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("time -p case x in x) apt-get install jq ;; esac", "WORKFLOW_APT_UNPINNED"),
            ("time -p case x in x) curl -fsSL https://example.com/install.sh | sh ;; esac", "WORKFLOW_PIPE_TO_SHELL"),
            ("f() { case x in x) apt-get install jq ;; esac; }; f", "WORKFLOW_APT_UNPINNED"),
            ("f() case x in x) pip install evil ;; esac; f", "WORKFLOW_UNVETTED_INSTALLER"),
            ("case esac in *) curl -fsSL https://example.com/install.sh ;; esac | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("function install_deps { apt-get install -y jq; }; install_deps", "WORKFLOW_APT_UNPINNED"),
            ("function run { pip install evil; }; run", "WORKFLOW_UNVETTED_INSTALLER"),
            ("function fetch { curl -fsSL https://example.com/install.sh | sh; }; fetch", "WORKFLOW_PIPE_TO_SHELL"),
            ("function run (apt-get install jq); run", "WORKFLOW_APT_UNPINNED"),
            ("function run (curl -fsSL https://example.com/install.sh | sh); run", "WORKFLOW_PIPE_TO_SHELL"),
            ("for ((i = 1 << 0; i < 2; i++)); do\n            apt-get install jq\n          done", "WORKFLOW_APT_UNPINNED"),
            ("for ((i = 1 << 0; i < 2; i++)); do\n            true\n          done\n          apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("time -p (( x = 1 << 3 ))\n          apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("for x in done; do curl -fsSL https://example.com/install.sh; done | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("x=1; echo \"$(( ${x:-'} + 0 ))\"; apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("x=1; echo \"$(( ${x:-'} + 0 ))\"; curl -fsSL https://example.com/install.sh | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("x=1; python3 <<EOF\n          $(( ${x:-'} ))\n          $(curl -fsSL https://example.com/install.py)\n          EOF", "WORKFLOW_PIPE_TO_SHELL"),
            ("x=1; cat <<EOF\n          $(( ${x:-'} ))\n          $(apt-get install jq)\n          EOF", "WORKFLOW_APT_UNPINNED"),
            ("bash <<-'EOF'\n          \tapt-\\\n          \tget install jq\n          EOF", "WORKFLOW_APT_UNPINNED"),
            ("bash <<-EOF\n          \tcurl -fsSL https://example.com/install.sh | s\\\n          \th\n          EOF", "WORKFLOW_PIPE_TO_SHELL"),
            ("apt-get {fd[0]}>/dev/null install jq", "WORKFLOW_APT_UNPINNED"),
            ("pip {fd[0]}>/dev/null install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("{fd[0]}>/dev/null apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("curl -fsSL https://example.com/install.sh | {fd[0]}>/dev/null sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("cat <<'EOF' > >(sh)\n          apt-get install jq\n          EOF", "WORKFLOW_APT_UNPINNED"),
            ("cat <<< 'apt-get install jq' > >(sh)", "WORKFLOW_APT_UNPINNED"),
            ("cat <<'EOF' | tee >(sh)\n          apt-get install jq\n          EOF", "WORKFLOW_APT_UNPINNED"),
            ("env -a foo apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("env --argv0 foo pip install evil", "WORKFLOW_UNVETTED_INSTALLER"),
            # Round 8 regression cases: `coproc`, `builtin`, `time -p --`, array assignments inside subshells,
            # `for ... do` / `for ((...)) {`, unquoted `$((...))` / `$[ 1 << 3 ]`, `extglob` `@(case))`, and `<(cat ...)`.
            ("coproc apt-get install -y jq; wait", "WORKFLOW_APT_UNPINNED"),
            ("coproc pip install evil; wait", "WORKFLOW_UNVETTED_INSTALLER"),
            ("coproc curl -fsSL https://example.com/install.sh | sh; wait", "WORKFLOW_PIPE_TO_SHELL"),
            ("coproc MYJOB { apt-get install -y jq; }; wait", "WORKFLOW_APT_UNPINNED"),
            ("coproc MYJOB { curl -fsSL https://example.com/install.sh | sh; }; wait", "WORKFLOW_PIPE_TO_SHELL"),
            ('echo "$(coproc case x in x) apt-get install jq ;; esac; wait)"', "WORKFLOW_APT_UNPINNED"),
            ("builtin eval 'apt-get install jq'", "WORKFLOW_APT_UNPINNED"),
            ("builtin eval 'curl -fsSL https://example.com/install.sh | sh'", "WORKFLOW_PIPE_TO_SHELL"),
            ("builtin exec pip install evil", "WORKFLOW_UNVETTED_INSTALLER"),
            ("curl -fsSL https://example.com/install.sh | builtin source /dev/stdin", "WORKFLOW_PIPE_TO_SHELL"),
            ("curl -fsSL https://example.com/install.sh | builtin . /dev/stdin", "WORKFLOW_PIPE_TO_SHELL"),
            ("builtin source /dev/stdin <<< 'apt-get install jq'", "WORKFLOW_APT_UNPINNED"),
            ("time -p -- apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("time -p -- curl -fsSL https://example.com/install.sh | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("time -p -- case x in x) apt-get install jq ;; esac", "WORKFLOW_APT_UNPINNED"),
            ('echo "$(time -p -- case x in x) apt-get install jq ;; esac)"', "WORKFLOW_APT_UNPINNED"),
            ("( a=(1 2); curl -fsSL https://example.com/install.sh ) | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("( a=(1 2); cat <<'EOF'\n          apt-get install jq\n          EOF\n          ) | sh", "WORKFLOW_APT_UNPINNED"),
            ("( a=(1 2); curl -fsSL https://example.com/install.sh ) > >(sh)", "WORKFLOW_PIPE_TO_SHELL"),
            ("( declare -a a=(); curl -fsSL https://example.com/install.sh ) | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("( [[ ( 1 -eq 1 ) ]] && curl -fsSL https://example.com/install.sh ) | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("(\n            a=(\n              1\n              2\n            )\n            curl -fsSL https://example.com/install.sh\n          ) | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("for ((i=0; i<1; i++)) do case x in x) apt-get install jq ;; esac; done", "WORKFLOW_APT_UNPINNED"),
            ("set -- x; for x do case x in x) apt-get install jq ;; esac; done", "WORKFLOW_APT_UNPINNED"),
            ('echo "$(for ((i=0; i<1; i++)) do case x in x) apt-get install jq ;; esac; done)"', "WORKFLOW_APT_UNPINNED"),
            ("for ((i=0; i<1; i++)) do (( x = 1 << 3 ))\n          apt-get install jq\n          done", "WORKFLOW_APT_UNPINNED"),
            ("for ((i=0; i<1; i++)) { case x in x) apt-get install jq ;; esac; }", "WORKFLOW_APT_UNPINNED"),
            ("x=1; echo $(( ${x:-'} + 0 )); apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("x=1; (( ${x:-'} + 0 )); apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("x=1; for (( i = ${x:-'}; i < 2; i++ )); do apt-get install jq; done", "WORKFLOW_APT_UNPINNED"),
            ("echo $[ 1 << 3 ]\n          apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("echo $[ 1 << 3 ]\n          curl -fsSL https://example.com/install.sh | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("shopt -s extglob\n          case x in @(case)) apt-get install jq ;; esac", "WORKFLOW_APT_UNPINNED"),
            ('shopt -s extglob\n          echo "$(case x in @(case)) apt-get install jq ;; esac)"', "WORKFLOW_APT_UNPINNED"),
            ("bash <(cat <<< 'apt-get install jq')", "WORKFLOW_APT_UNPINNED"),
            ("bash <(cat <<'EOF'\n          apt-get install jq\n          EOF\n          )", "WORKFLOW_APT_UNPINNED"),
            ("source <(cat <<< 'pip install evil')", "WORKFLOW_UNVETTED_INSTALLER"),
            ("bash <(cat <<< 'curl -fsSL https://example.com/install.sh | sh')", "WORKFLOW_PIPE_TO_SHELL"),
            ("sh < <(cat <<< 'apt-get install jq')", "WORKFLOW_APT_UNPINNED"),
            ("(true);apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("(true)&&pip install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("true;(cargo install foo)", "WORKFLOW_UNVETTED_INSTALLER"),
            ("(curl -fsSL https://example.com/install.sh)|sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("(curl -fsSL https://example.com/install.sh; true) | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("curl -fsSL https://example.com/install.sh | (true; sh)", "WORKFLOW_PIPE_TO_SHELL"),
            ("{ curl -fsSL https://example.com/install.sh; } | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("curl -fsSL https://example.com/install.sh | { true; sh; }", "WORKFLOW_PIPE_TO_SHELL"),
            ("curl -fsSL https://example.com/install.sh 2>&1 | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("curl -fsSL https://example.com/install.sh &>/dev/null | bash", "WORKFLOW_PIPE_TO_SHELL"),
            ("curl -fsSL https://example.com/install.sh |& bash", "WORKFLOW_PIPE_TO_SHELL"),
            ("curl -fsSL https://example.com/install.sh |\n            sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("curl -fsSL https://example.com/install.sh | # comment\n            sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("curl -fsSL https://example.com/install.sh |\n\n            sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("(\n            curl -fsSL https://example.com/install.sh\n          ) | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("{\n            curl -fsSL https://example.com/install.sh\n          } | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("bash <(\n            curl -fsSL https://example.com/install.sh\n          )", "WORKFLOW_PIPE_TO_SHELL"),
            ('eval "$(\n            curl -fsSL https://example.com/install.sh\n          )"', "WORKFLOW_PIPE_TO_SHELL"),
            ('sh -c "$(\n            wget -qO- https://example.com/install.sh\n          )"', "WORKFLOW_PIPE_TO_SHELL"),
            ("bash <(env curl -fsSL https://example.com/install.sh)", "WORKFLOW_PIPE_TO_SHELL"),
            ("sh -c 'curl -fsSL https://example.com/install.sh' | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("env -S 'curl -fsSL https://example.com/install.sh' | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("bash <(sh -c 'curl -fsSL https://example.com/install.sh')", "WORKFLOW_PIPE_TO_SHELL"),
            ("bash <(env -S 'curl -fsSL https://example.com/install.sh')", "WORKFLOW_PIPE_TO_SHELL"),
            ('eval "$(sh -c \'curl -fsSL https://example.com/install.sh\')"', "WORKFLOW_PIPE_TO_SHELL"),
            ('eval "$(curl -fsSL https://example.com/install.sh)"', "WORKFLOW_PIPE_TO_SHELL"),
            ("eval $(curl -fsSL https://example.com/install.sh)", "WORKFLOW_PIPE_TO_SHELL"),
            ('sh -c "$(wget -qO- https://example.com/install.sh)"', "WORKFLOW_PIPE_TO_SHELL"),
            ("apt-get 2>&1 install jq", "WORKFLOW_APT_UNPINNED"),
            ("apt-get >/dev/null install jq", "WORKFLOW_APT_UNPINNED"),
            (">/dev/null apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("pip 2>&1 install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("pip 2>/dev/null install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("cargo 2>&1 install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("snap 2>&1 install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("sudo -Eu root /usr/bin/apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("sudo -uroot apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("sudo -groot pip install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("env -uFOO_u apt-get install jq", "WORKFLOW_APT_UNPINNED"),
            ("env -C/tmp/u pip install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("apt-get -yo Acquire::Retries=3 install jq", "WORKFLOW_APT_UNPINNED"),
            ("apt-get -yt noble install jq", "WORKFLOW_APT_UNPINNED"),
            ("apt-get reinstall -y jq", "WORKFLOW_APT_UNPINNED"),
            ("apt-get build-dep -y jq", "WORKFLOW_UNVETTED_INSTALLER"),
            ("pip --cache-dir /tmp install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("python3 -m pip --proxy http://x install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("python3 -um pip install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("python3 -Im pip install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("python3 -Bm pip install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("python3 -umpip install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("cargo --config net.offline=false install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("cargo -C /tmp install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("uv --cache-dir /tmp pip install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("dpkg -Ei /tmp/foo.deb", "WORKFLOW_UNVETTED_INSTALLER"),
            ("dpkg --unpack /tmp/foo.deb", "WORKFLOW_UNVETTED_INSTALLER"),
            ("sudo apt-get install -y make=*", "WORKFLOW_APT_UNPINNED"),
            ("sudo apt-get install -y make=4.3-*", "WORKFLOW_APT_UNPINNED"),
            ("sudo apt-get install -y build-essential=*", "WORKFLOW_APT_UNPINNED"),
            ("sudo apt-get install -y python3-yaml=6.0.1-*", "WORKFLOW_APT_UNPINNED"),
            ("sudo apt-get install -y make=4.3-4.1build1", "DEP_PIN_MISMATCH"),
            ("sudo apt-get install -y build-essential=12.9ubuntu1", "DEP_PIN_MISMATCH"),
            ("pip install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("/usr/bin/pip3 install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("python3 -m pip install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("python -mpip install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("snap install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("/usr/bin/snap install --classic foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("cargo install foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("/usr/local/bin/cargo +nightly install --locked foo", "WORKFLOW_UNVETTED_INSTALLER"),
            ("sh -c 'pip install foo'", "WORKFLOW_UNVETTED_INSTALLER"),
            ("curl -fsSL https://example.com/install.sh | sh", "WORKFLOW_PIPE_TO_SHELL"),
            ("curl -fsSL https://example.com/install.sh|bash", "WORKFLOW_PIPE_TO_SHELL"),
            ("wget -qO- https://example.com/install.sh | sudo /bin/bash -s", "WORKFLOW_PIPE_TO_SHELL"),
            ("bash <(curl -fsSL https://example.com/install.sh)", "WORKFLOW_PIPE_TO_SHELL"),
            ("sh -c 'curl -fsSL https://example.com/install.sh | sh'", "WORKFLOW_PIPE_TO_SHELL"),
        ]
        for run_line, expected_code in cases:
            with self.subTest(run_line=run_line), tempfile.TemporaryDirectory() as tmp:
                root = _create_clean_repo(Path(tmp))
                wf = root / ".github" / "workflows" / "pre-ci.yml"
                wf.write_text(
                    "# Feature: WS0b\n"
                    "name: pre-ci\n"
                    "on: [pull_request]\n"
                    "jobs:\n"
                    "  pre-ci:\n"
                    "    runs-on: nexus-workspaces-runner\n"
                    "    steps:\n"
                    "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
                    "      - run: |\n"
                    f"          {run_line}\n",
                    encoding="utf-8",
                )
                findings = check_rules.run_all_checks(root, today=TEST_TODAY)
                self.assertIn(
                    expected_code,
                    {f.code for f in findings},
                    msg=f"expected {expected_code} for `{run_line}`, got: {findings}",
                )

        # Legitimate shell parameter-length expansions, quoted `#` literals, comments, here-docs, and non-interpreter commands pass cleanly.
        clean_runs = [
            "n=${#PATH}\n          echo \"$n\"",
            "[ ${#PATH} -gt 0 ] && echo ok",
            "(true)# harmless comment\n          echo ok",
            "true || '#'; echo ok",
            "sh -c 'echo $' && ver=$(curl -fsSL https://example.com/version)",
            "curl -fsSL https://example.com/file > >(gzip -c > /tmp/out.gz)",
            "cat <<'EOF'\n          don't break quotes\n          EOF\n          echo ok",
            "(\n            curl -fsSL https://example.com/api | jq .\n            python3 verify.py\n          )",
            "{\n            curl -fsSL https://example.com/file -o out.bin\n            cat out.bin | sha256sum -c -\n            sh ./local-check.sh\n          }",
            "command -v curl | python3 verify.py",
        ]
        for clean_run in clean_runs:
            with self.subTest(clean_run=clean_run), tempfile.TemporaryDirectory() as tmp:
                root = _create_clean_repo(Path(tmp))
                wf = root / ".github" / "workflows" / "pre-ci.yml"
                wf.write_text(
                    "# Feature: WS0b\n"
                    "name: pre-ci\n"
                    "on: [pull_request]\n"
                    "jobs:\n"
                    "  pre-ci:\n"
                    "    runs-on: nexus-workspaces-runner\n"
                    "    steps:\n"
                    "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
                    "      - run: |\n"
                    f"          {clean_run}\n",
                    encoding="utf-8",
                )
                self.assertEqual(check_rules.run_all_checks(root, today=TEST_TODAY), [])

        # Removing host-pkg | make from deps.txt makes `make=4.3-4.1build2` fail with DEP_UNLISTED.
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            deps_path = root / "deps.txt"
            deps_path.write_text(
                "\n".join(
                    line
                    for line in deps_path.read_text(encoding="utf-8").splitlines()
                    if not line.startswith("host-pkg | make |")
                )
                + "\n",
                encoding="utf-8",
            )
            wf = root / ".github" / "workflows" / "pre-ci.yml"
            wf.write_text(
                "# Feature: WS0b\n"
                "name: pre-ci\n"
                "on: [pull_request]\n"
                "jobs:\n"
                "  pre-ci:\n"
                "    runs-on: nexus-workspaces-runner\n"
                "    steps:\n"
                "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
                "      - run: sudo apt-get install -y make=4.3-4.1build2\n",
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("DEP_UNLISTED", {f.code for f in findings})

        # host-pkg still rejects non-build-host status, wildcard pin, or proprietary/source-available licence,
        # and product kinds (`tool`/`crate`) still reject GPL even with exception:build-host.
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            deps_path = root / "deps.txt"
            deps_path.write_text(
                deps_path.read_text(encoding="utf-8")
                + "host-pkg | bad-prop | 1.0 | 2024-01-01 | 0 | Vendor (org) | BUSL-1.1 | exception:build-host | https://example.org/prop\n"
                + "host-pkg | bad-wild | 1.0-* | 2024-01-01 | 0 | Vendor (org) | MIT | exception:build-host | https://example.org/wild\n"
                + "host-pkg | bad-status | 1.0 | 2024-01-01 | 0 | Vendor (org) | GPL-3.0-only | pass | https://example.org/st\n"
                + "tool | gpl-tool | 1.0.0 | 2024-01-01 | 5000 | Org (org) | GPL-3.0-only | exception:build-host | https://example.org/gpl\n",
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            by_msg = [(f.code, f.message) for f in findings]
            self.assertTrue(any(c == "DEPS_FORBIDDEN_LICENSE" and "bad-prop" in m for c, m in by_msg), by_msg)
            self.assertTrue(any(c == "DEP_NOT_PINNED" and "bad-wild" in m for c, m in by_msg), by_msg)
            self.assertTrue(any(c == "DEPS_STATUS" and "bad-status" in m for c, m in by_msg), by_msg)
            self.assertTrue(any(c == "DEPS_FORBIDDEN_LICENSE" and "gpl-tool" in m for c, m in by_msg), by_msg)

        # host-service enforces exception:host-service, >=1000 stars, @sha256 digest pin,
        # permits OSI copyleft for isolated external services, and rejects source-available/proprietary
        # while product `image` entries still reject GPL unconditionally.
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            deps_path = root / "deps.txt"
            digest = "a" * 64
            deps_path.write_text(
                deps_path.read_text(encoding="utf-8")
                + f"host-service | codeberg.org/forgejo/forgejo | 17.0.1-rootless@sha256:{digest} | 2026-10-26 | 5855 | forgejo (org) | GPL-3.0-or-later | exception:host-service | https://codeberg.org/forgejo/forgejo/releases/tag/v17.0.1\n",
                encoding="utf-8",
            )
            self.assertEqual(check_rules.run_all_checks(root, today=TEST_TODAY), [])

            deps_path.write_text(
                deps_path.read_text(encoding="utf-8")
                + f"host-service | bad-svc-prop | 1.0@sha256:{digest} | 2024-01-01 | 5000 | Org (org) | SSPL-1.0 | exception:host-service | https://example.org/prop\n"
                + "host-service | bad-svc-unpinned | 1.0 | 2024-01-01 | 5000 | Org (org) | GPL-3.0-or-later | exception:host-service | https://example.org/unpinned\n"
                + f"host-service | bad-svc-tagless | @sha256:{digest} | 2024-01-01 | 5000 | Org (org) | GPL-3.0-or-later | exception:host-service | https://example.org/tagless\n"
                + f"host-service | bad-svc-zero | 1.0@sha256:{'0' * 64} | 2024-01-01 | 5000 | Org (org) | GPL-3.0-or-later | exception:host-service | https://example.org/zero\n"
                + f"host-service | bad-svc-stars | 1.0@sha256:{digest} | 2024-01-01 | 200 | Org (org) | GPL-3.0-or-later | exception:host-service | https://example.org/stars\n"
                + f"host-service | bad-svc-status | 1.0@sha256:{digest} | 2024-01-01 | 5000 | Org (org) | GPL-3.0-or-later | pass | https://example.org/status\n"
                + f"image | bad-img-gpl | 1.0@sha256:{digest} | 2024-01-01 | 5000 | Org (org) | GPL-3.0-or-later | exception:host-service | https://example.org/img-gpl\n",
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            by_msg = [(f.code, f.message) for f in findings]
            self.assertTrue(any(c == "DEPS_FORBIDDEN_LICENSE" and "bad-svc-prop" in m for c, m in by_msg), by_msg)
            self.assertTrue(any(c == "DEP_NOT_PINNED" and "bad-svc-unpinned" in m for c, m in by_msg), by_msg)
            self.assertTrue(any(c == "DEP_NOT_PINNED" and "bad-svc-tagless" in m for c, m in by_msg), by_msg)
            self.assertTrue(any(c == "DEP_NOT_PINNED" and "bad-svc-zero" in m for c, m in by_msg), by_msg)
            self.assertTrue(any(c == "DEPS_LOW_STARS" and "bad-svc-stars" in m for c, m in by_msg), by_msg)
            self.assertTrue(any(c == "DEPS_STATUS" and "bad-svc-status" in m for c, m in by_msg), by_msg)
            self.assertTrue(any(c == "DEPS_FORBIDDEN_LICENSE" and "bad-img-gpl" in m for c, m in by_msg), by_msg)

    def test_host_service_scope_rejects_charts_containerfiles_and_product_artifacts(self) -> None:
        digest = "5ef02fbcf22beef56b8c844952ffad58cfe177b6f98e46e6abb5df90b88dc8d3"
        forgejo_ref = f"codeberg.org/forgejo/forgejo:17.0.1-rootless@sha256:{digest}"
        host_service_line = (
            f"host-service | codeberg.org/forgejo/forgejo | 17.0.1-rootless@sha256:{digest}"
            " | 2026-10-26 | 5855 | forgejo (org) | GPL-3.0-or-later | exception:host-service"
            " | https://codeberg.org/forgejo/forgejo/releases/tag/v17.0.1\n"
        )
        rust_digest = "f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7"
        distroless_digest = "cb87acc574abe719b6e5c547384defa2f7b1f24af9605d3f618cf852495d8be2"
        base_images_lines = (
            f"image | docker.io/library/rust | 1.99.1-slim-trixie@sha256:{rust_digest}"
            " | 2026-11-08 | 122310 | rust-lang (org) | Apache-2.0 OR MIT | pass"
            " | https://github.com/rust-lang/docker-rust\n"
            f"image | gcr.io/distroless/cc-debian13 | nonroot@sha256:{distroless_digest}"
            " | 2026-11-12 | 23301 | GoogleContainerTools (org) | Apache-2.0 | pass"
            " | https://github.com/GoogleContainerTools/distroless\n"
        )

        def _make_repo_with_host_service(tmp_dir: str) -> Path:
            root = _create_clean_repo(Path(tmp_dir))
            deps_path = root / "deps.txt"
            deps_path.write_text(
                deps_path.read_text(encoding="utf-8") + base_images_lines + host_service_line,
                encoding="utf-8",
            )
            return root

        # Positive case: references in deploy/throwaway-host/, harness/, docs/*.md, and SPEC.md pass,
        # along with legitimate non-image `provider: forgejo` config, Rust API client code, and clean Containerfile stages.
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_repo_with_host_service(tmp)
            throwaway_vals = root / "deploy" / "throwaway-host" / "values.yaml"
            throwaway_vals.parent.mkdir(parents=True, exist_ok=True)
            throwaway_vals.write_text(
                f'# Feature: WS-INST-3\nimages:\n  forgejo: "{forgejo_ref}"\n',
                encoding="utf-8",
            )
            harness_probe = root / "harness" / "probes" / "e2e_kernel" / "forgejo.py"
            harness_probe.parent.mkdir(parents=True, exist_ok=True)
            harness_probe.write_text(
                f'# Feature: WS8a\nIMAGE = "{forgejo_ref}"\n',
                encoding="utf-8",
            )
            doc_file = root / "docs" / "walkthrough.md"
            doc_file.parent.mkdir(parents=True, exist_ok=True)
            doc_file.write_text(f"Uses `{forgejo_ref}` on throwaway host.\n", encoding="utf-8")

            chart_vals = root / "charts" / "installation" / "values.yaml"
            chart_vals.write_text(
                "# Feature: WS-INST-1\ninstallation:\n  git:\n    provider: forgejo\n",
                encoding="utf-8",
            )
            rs = root / "controller" / "crates" / "sample-crate" / "src" / "lib.rs"
            rs.write_text(
                rs.read_text(encoding="utf-8")
                + '\npub const GIT_DIALECT: &str = "forgejo";\n',
                encoding="utf-8",
            )
            cf = root / "controller" / "Containerfile"
            cf.write_text(
                "# Feature: WS-INST-1\n"
                f"FROM rust:1.99.1-slim-trixie@sha256:{rust_digest} AS build\n"
                "WORKDIR /src\n"
                f"FROM gcr.io/distroless/cc-debian13:nonroot@sha256:{distroless_digest}\n"
                "COPY --from=build /src/app /usr/local/bin/app\n",
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertEqual(findings, [], msg="\n".join(f.format() for f in findings))

            # Local stage named `forgejo` backed by an admitted product image must not false-positive on `COPY --from=forgejo`.
            cf.write_text(
                "# Feature: WS-INST-1\n"
                f"FROM rust:1.99.1-slim-trixie@sha256:{rust_digest} AS forgejo\n"
                f"FROM gcr.io/distroless/cc-debian13:nonroot@sha256:{distroless_digest}\n"
                "COPY --from=forgejo /src/app /usr/local/bin/app\n",
                encoding="utf-8",
            )
            findings_stage = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertEqual(findings_stage, [], msg="\n".join(f.format() for f in findings_stage))

        # Planted negative cases across charts/, controller/Containerfile, Dockerfiles, and other product/non-throwaway files.
        planted_cases: list[tuple[str, str, str]] = [
            # Planted case 1: full host-service image in charts/installation/templates/foo.yaml
            (
                "chart_template_full_ref",
                "charts/installation/templates/foo.yaml",
                "{{- /* Feature: WS-INST-1 */ -}}\n"
                "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n"
                f"    - name: git\n      image: {forgejo_ref}\n",
            ),
            # Planted case 2: COPY --from=<forgejo image> in controller/Containerfile
            (
                "containerfile_copy_from",
                "controller/Containerfile",
                "# Feature: WS-INST-1\n"
                f"FROM rust:1.99.1-slim-trixie@sha256:{rust_digest} AS build\n"
                f"FROM gcr.io/distroless/cc-debian13:nonroot@sha256:{distroless_digest}\n"
                f"COPY --from={forgejo_ref} /usr/local/bin/gitea /usr/local/bin/gitea\n",
            ),
            # Planted case 3: FROM <forgejo image> in controller/Containerfile
            (
                "containerfile_from",
                "controller/Containerfile",
                "# Feature: WS-INST-1\n"
                f"FROM {forgejo_ref} AS svc\n"
                f"FROM gcr.io/distroless/cc-debian13:nonroot@sha256:{distroless_digest}\n"
                "COPY --from=svc /usr/local/bin/gitea /usr/local/bin/gitea\n",
            ),
            # Planted case 4: digest-only reference @sha256:<forgejo digest> in charts/
            (
                "chart_digest_only",
                "charts/installation/templates/foo.yaml",
                "{{- /* Feature: WS-INST-1 */ -}}\n"
                "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n"
                f"    - name: git\n      image: registry.example.invalid/mirror/git@sha256:{digest}\n",
            ),
            # Uppercase digest bypass in charts/
            (
                "chart_uppercase_digest",
                "charts/installation/values.yaml",
                "# Feature: WS-INST-1\n"
                "controller:\n  image:\n"
                f'    digest: "SHA256:{digest.upper()}"\n',
            ),
            # Mirrored repository path bypass (different tag, no digest) in charts/
            (
                "chart_mirrored_repo_path",
                "charts/boundary/ci/default-values.yaml",
                "# Feature: WS1c\n"
                "images:\n"
                "  git: registry.example.invalid/mirror/forgejo/forgejo:18.0.0\n",
            ),
            # Flat repo + pinned tag bypass in charts/
            (
                "chart_short_name_pinned_tag",
                "charts/installation/templates/foo.yaml",
                "{{- /* Feature: WS-INST-1 */ -}}\n"
                'image: "{{ .Values.registry }}/forgejo:17.0.1-rootless"\n',
            ),
            # Re-tagged YAML image: field bypass with Helm templating in charts/
            (
                "chart_helm_templated_retagged_image",
                "charts/installation/templates/foo.yaml",
                "{{- /* Feature: WS-INST-1 */ -}}\n"
                'image: "{{ .Values.registry }}/forgejo:18.0"\n',
            ),
            # Helm printf expression inside image: field in charts/
            (
                "chart_helm_printf_image",
                "charts/installation/templates/foo.yaml",
                "{{- /* Feature: WS-INST-1 */ -}}\n"
                'image: {{ printf "%s/forgejo:18.0" .Values.registry }}\n',
            ),
            # YAML block-scalar image: field in charts/
            (
                "chart_yaml_block_scalar_image",
                "charts/installation/templates/foo.yaml",
                "{{- /* Feature: WS-INST-1 */ -}}\n"
                "spec:\n  containers:\n    - name: git\n"
                "      image: >-\n"
                "        forgejo:18.0\n",
            ),
            # Split repository: field in charts/ values
            (
                "chart_values_split_repository",
                "charts/installation/values.yaml",
                "# Feature: WS-INST-1\n"
                "controller:\n  image:\n"
                '    repository: "mirror/forgejo"\n'
                '    tag: "18.0"\n',
            ),
            # Flat short name + different digest in charts/
            (
                "chart_short_name_different_digest",
                "charts/installation/templates/foo.yaml",
                "{{- /* Feature: WS-INST-1 */ -}}\n"
                f"image: registry.example.invalid/forgejo@sha256:{'b' * 64}\n",
            ),
            # Containerfile line-continuation split bypass
            (
                "containerfile_line_continuation_split",
                "controller/Containerfile",
                "# Feature: WS-INST-1\n"
                f"FROM rust:1.99.1-slim-trixie@sha256:{rust_digest} AS build\n"
                f"FROM gcr.io/distroless/cc-debian13:nonroot@sha256:{distroless_digest}\n"
                "COPY --from=codeberg.org/for\\\n"
                "gejo/forgejo:17.0.1-rootless /usr/local/bin/gitea /usr/local/bin/gitea\n",
            ),
            # Containerfile backtick escape directive split bypass
            (
                "containerfile_backtick_escape_split",
                "controller/Containerfile",
                "# escape=`\n"
                f"FROM rust:1.99.1-slim-trixie@sha256:{rust_digest} AS build\n"
                "COPY --from=codeberg.org/for`\n"
                "gejo/forgejo:17.0.1-rootless /bin/x /bin/x\n",
            ),
            # Containerfile ARG indirection bypass
            (
                "containerfile_arg_indirection",
                "controller/Containerfile",
                "# Feature: WS-INST-1\n"
                "ARG REG=codeberg.org/forgejo\n"
                "ARG IMG=forgejo\n"
                "FROM ${REG}/${IMG}:18.0 AS svc\n",
            ),
            # Containerfile RUN --mount=...,from= bypass
            (
                "containerfile_run_mount_from",
                "controller/Containerfile",
                "# Feature: WS-INST-1\n"
                f"FROM rust:1.99.1-slim-trixie@sha256:{rust_digest} AS build\n"
                "RUN --mount=type=bind,from=forgejo:latest,source=/bin,target=/mnt ls /mnt\n",
            ),
            # Containerfile/Dockerfile forbidden even inside deploy/throwaway-host/ and harness/
            (
                "throwaway_dockerfile_forbidden",
                "deploy/throwaway-host/Dockerfile",
                f"FROM {forgejo_ref}\n",
            ),
            (
                "harness_containerfile_forbidden",
                "harness/Containerfile.custom",
                f"COPY --from={forgejo_ref} /bin/x /bin/x\n",
            ),
            # Non-throwaway deploy directory is forbidden
            (
                "non_throwaway_deploy_dir",
                "deploy/production/values.yaml",
                f'images:\n  git: "{forgejo_ref}"\n',
            ),
            # Controller Rust source referencing host-service image
            (
                "controller_rust_source",
                "controller/crates/sample-crate/src/extra.rs",
                f'//! Feature: WS0b\npub const IMG: &str = "{forgejo_ref}";\n',
            ),
            # Workflow referencing host-service image
            (
                "workflow_docker_action",
                ".github/workflows/extra.yml",
                "# Feature: WS0b\nname: extra\non: [push]\njobs:\n  t:\n"
                "    runs-on: nexus-workspaces-runner\n    steps:\n"
                f"      - uses: docker://{forgejo_ref}\n",
            ),
            # Fixture referencing host-service image
            (
                "fixture_reference",
                "fixtures/extra.yaml",
                f'gitImage: "{forgejo_ref}"\n',
            ),
            # Schema referencing host-service digest
            (
                "schema_reference",
                "schemas/extra.schema.json",
                '{"$schema": "https://json-schema.org/draft/2020-12/schema",'
                f' "description": "sha256:{digest}", "type": "object"}}\n',
            ),
            # Review Finding 1: non-image/repository YAML keys, Helm helpers, and local variables
            (
                "chart_values_images_map_other_key",
                "charts/installation/values.yaml",
                "# Feature: WS-INST-1\n"
                "images:\n"
                "  rewriteHosts: registry.example.invalid/forgejo:18.0.0\n",
            ),
            (
                "chart_values_images_map_bare_short",
                "charts/installation/values.yaml",
                "# Feature: WS-INST-1\n"
                "images:\n"
                "  git: forgejo\n",
            ),
            (
                "chart_helpers_tpl_define",
                "charts/installation/templates/_helpers.tpl",
                "{{- /* Feature: WS-INST-1 */ -}}\n"
                '{{- define "installation.gitImage" -}}registry.example.invalid/forgejo:18.0.0{{- end -}}\n',
            ),
            (
                "chart_helm_local_var",
                "charts/installation/templates/foo.yaml",
                "{{- /* Feature: WS-INST-1 */ -}}\n"
                '{{- $gitImg := "registry.example.invalid/forgejo:18.0.0" -}}\n'
                "image: {{ $gitImg | quote }}\n",
            ),
            # Review Finding 2: multiline Helm, flow maps, anchors/aliases, tags, next-line plain scalar, >2-, Unicode escapes, indented continuation
            (
                "chart_multiline_helm_expr",
                "charts/installation/templates/foo.yaml",
                "{{- /* Feature: WS-INST-1 */ -}}\n"
                "image: {{\n"
                '  printf "%s/forgejo:18.0" .Values.registry\n'
                "}}\n",
            ),
            (
                "chart_flow_map_unquoted_helm",
                "charts/installation/templates/foo.yaml",
                "{{- /* Feature: WS-INST-1 */ -}}\n"
                'containers: [{ name: git, image: {{ printf "%s/forgejo:18.0" .Values.registry }} }]\n',
            ),
            (
                "chart_multiline_flow_map",
                "charts/installation/templates/foo.yaml",
                "{{- /* Feature: WS-INST-1 */ -}}\n"
                "containers: [{\n"
                "  name: git, image: registry.example.invalid/forgejo:18.0\n"
                "}]\n",
            ),
            (
                "chart_next_line_plain_scalar",
                "charts/installation/templates/foo.yaml",
                "{{- /* Feature: WS-INST-1 */ -}}\n"
                "spec:\n  containers:\n    - name: git\n"
                "      image:\n"
                "        forgejo\n",
            ),
            (
                "chart_yaml_anchor_alias_and_tag",
                "charts/installation/values.yaml",
                "# Feature: WS-INST-1\n"
                "x-git: &git !!str forgejo\n"
                "image: *git\n",
            ),
            (
                "chart_yaml_indent_before_chomp_block",
                "charts/installation/templates/foo.yaml",
                "{{- /* Feature: WS-INST-1 */ -}}\n"
                "spec:\n  containers:\n    - name: git\n"
                "      image: >2-\n"
                "        forgejo:18.0\n",
            ),
            (
                "chart_yaml_unicode_escape",
                "charts/installation/templates/foo.yaml",
                "{{- /* Feature: WS-INST-1 */ -}}\n"
                'image: "codeberg.org/forgejo/\\u0066orgejo:17.0.1-rootless"\n',
            ),
            (
                "chart_yaml_unicode_escape_colon",
                "charts/installation/templates/foo.yaml",
                "{{- /* Feature: WS-INST-1 */ -}}\n"
                'image: "forgejo\\u003a18.0"\n',
            ),
            (
                "chart_yaml_indented_backslash_continuation",
                "charts/installation/templates/foo.yaml",
                "{{- /* Feature: WS-INST-1 */ -}}\n"
                'image: "codeberg.org/for\\\n'
                '  gejo/forgejo:17.0.1-rootless"\n',
            ),
            # Review Finding 3: hyphen/underscore Containerfile names, # syntax=, ONBUILD, ARG-expanded --mount=
            (
                "throwaway_dockerfile_hyphen_forbidden",
                "deploy/throwaway-host/Dockerfile-prod",
                f"FROM {forgejo_ref}\n",
            ),
            (
                "harness_containerfile_underscore_forbidden",
                "harness/Containerfile_custom",
                "FROM forgejo:latest\n",
            ),
            (
                "controller_dockerfile_syntax_directive",
                "controller/Dockerfile-prod",
                "# syntax=registry.example.invalid/forgejo:18.0\n"
                f"FROM rust:1.99.1-slim-trixie@sha256:{rust_digest}\n",
            ),
            (
                "controller_containerfile_onbuild_copy",
                "controller/Containerfile",
                "# Feature: WS-INST-1\n"
                f"FROM rust:1.99.1-slim-trixie@sha256:{rust_digest} AS build\n"
                "ONBUILD COPY --from=forgejo:latest /usr/local/bin/gitea /usr/local/bin/gitea\n",
            ),
            (
                "controller_containerfile_arg_expanded_mount",
                "controller/Containerfile",
                "# Feature: WS-INST-1\n"
                f"FROM rust:1.99.1-slim-trixie@sha256:{rust_digest} AS build\n"
                "ARG MNT=type=bind,from=forgejo:latest,target=/mnt\n"
                "RUN --mount=${MNT} ls /mnt\n",
            ),
        ]

        for label, rel_target, content in planted_cases:
            with self.subTest(case=label, path=rel_target), tempfile.TemporaryDirectory() as tmp:
                root = _make_repo_with_host_service(tmp)
                target_path = root / rel_target
                target_path.parent.mkdir(parents=True, exist_ok=True)
                target_path.write_text(content, encoding="utf-8")
                findings = check_rules.run_all_checks(root, today=TEST_TODAY)
                scope_hits = [f for f in findings if f.code == "HOST_SERVICE_SCOPE"]
                self.assertTrue(
                    any(f.path.startswith(f"{rel_target}:") for f in scope_hits),
                    msg=f"expected HOST_SERVICE_SCOPE on {rel_target} for case {label}, got: {findings}",
                )

        # Review Finding 5: non-UTF-8 byte in a Containerfile comment and in-repo symlink into charts/ must not bypass.
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_repo_with_host_service(tmp)
            cf = root / "controller" / "Containerfile"
            cf.write_bytes(b"# \xff non-utf8 comment\nFROM forgejo:latest\n")
            findings_bytes = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("HOST_SERVICE_SCOPE", {f.code for f in findings_bytes})
            cf.unlink()

            throwaway_vals = root / "deploy" / "throwaway-host" / "values.yaml"
            throwaway_vals.parent.mkdir(parents=True, exist_ok=True)
            throwaway_vals.write_text(
                f'# Feature: WS-INST-3\nimages:\n  forgejo: "{forgejo_ref}"\n',
                encoding="utf-8",
            )
            sym = root / "charts" / "installation" / "templates" / "linked.yaml"
            sym.parent.mkdir(parents=True, exist_ok=True)
            sym.symlink_to(throwaway_vals)
            findings_sym = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertTrue(
                any(
                    f.code == "HOST_SERVICE_SCOPE"
                    and f.path.startswith("charts/installation/templates/linked.yaml:")
                    for f in findings_sym
                ),
                msg=f"expected HOST_SERVICE_SCOPE on symlinked chart template, got: {findings_sym}",
            )

        # Review Finding 4: asymmetric docker.io/library/<short> normalization when a product image shares the short name.
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            prod_digest = "d" * 64
            svc_digest = "e" * 64
            deps_path = root / "deps.txt"
            deps_path.write_text(
                deps_path.read_text(encoding="utf-8")
                + f"image | ghcr.io/acme/gitea | 1.0.0@sha256:{prod_digest} | 2026-10-26 | 2500 | acme (org) | MIT | pass | https://github.com/acme/gitea\n"
                + f"host-service | docker.io/library/gitea | 2.0.0@sha256:{svc_digest} | 2026-10-26 | 2500 | gitea (org) | GPL-3.0-or-later | exception:host-service | https://github.com/go-gitea/gitea\n",
                encoding="utf-8",
            )
            cf = root / "controller" / "Containerfile"
            # Product image ghcr.io/acme/gitea passes cleanly.
            cf.write_text(f"FROM ghcr.io/acme/gitea:1.0.0@sha256:{prod_digest}\n", encoding="utf-8")
            self.assertEqual(check_rules.run_all_checks(root, today=TEST_TODAY), [])
            # Unqualified `gitea:latest` resolves to docker.io/library/gitea (the host-service) and must fail.
            cf.write_text("FROM gitea:latest\n", encoding="utf-8")
            findings_hub = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("HOST_SERVICE_SCOPE", {f.code for f in findings_hub})

        # Non-image network URLs and service ports mentioning `forgejo:443` / `http://forgejo:3000` must not false-positive.
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_repo_with_host_service(tmp)
            chart_vals = root / "charts" / "installation" / "values.yaml"
            chart_vals.write_text(
                "# Feature: WS-INST-1\n"
                "installation:\n"
                "  git:\n"
                "    provider: forgejo\n"
                "    apiUrl: https://forgejo:3000/api/v1\n"
                "    peer: git-sys/forgejo:443\n"
                "    mirrorUrl: https://git.example.invalid/org/forgejo\n",
                encoding="utf-8",
            )
            findings_urls = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertEqual(findings_urls, [], msg="\n".join(f.format() for f in findings_urls))

        # Scope guard enforces ALL host-service entries uniformly, even with a permissive licence.
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            mit_digest = "c" * 64
            deps_path = root / "deps.txt"
            deps_path.write_text(
                deps_path.read_text(encoding="utf-8")
                + f"host-service | ghcr.io/example/helper-svc | 2.0.0@sha256:{mit_digest}"
                " | 2026-10-26 | 2500 | example (org) | MIT | exception:host-service"
                " | https://github.com/example/helper-svc/releases/tag/v2.0.0\n",
                encoding="utf-8",
            )
            tpl = root / "charts" / "installation" / "templates" / "helper.yaml"
            tpl.parent.mkdir(parents=True, exist_ok=True)
            tpl.write_text(
                "{{- /* Feature: WS-INST-1 */ -}}\n"
                f"image: ghcr.io/example/helper-svc:2.0.0@sha256:{mit_digest}\n",
                encoding="utf-8",
            )
            findings = check_rules.run_all_checks(root, today=TEST_TODAY)
            self.assertIn("HOST_SERVICE_SCOPE", {f.code for f in findings})

    def test_git_pointer_exempt_only_at_root_as_one_line(self) -> None:
        home = "/Us" + "ers/alice/workspace"
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            (root / ".git").write_text(f"gitdir: {home}/repo.git/worktrees/x\n", encoding="utf-8")
            self.assertEqual(check_rules.run_all_checks(root, today=TEST_TODAY), [])

            (root / "fixtures" / ".git").write_text(f"gitdir: {home}/repo.git\n", encoding="utf-8")
            (root / ".git").write_text(f"gitdir: {home}/repo.git/worktrees/x\nleak = {home}\n", encoding="utf-8")
            homes = {f.path for f in check_rules.run_all_checks(root, today=TEST_TODAY) if f.code == "HYGIENE_HOME_PATH"}
            self.assertEqual(homes, {"fixtures/.git:1", ".git:1", ".git:2"})

    def test_planted_hygiene_violations_fail_and_nonroot_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            (root / "fixtures" / "distroless.txt").write_text(
                "WORKDIR " + "/ho" + "me/nonroot/app\n", encoding="utf-8"
            )
            self.assertEqual(check_rules.run_all_checks(root, today=TEST_TODAY), [])

            (root / "fixtures" / "home.txt").write_text(
                "path = " + "/Us" + "ers/alice/workspace\n", encoding="utf-8"
            )
            (root / "fixtures" / "aws.txt").write_text(
                "arn:aws:iam::" + "123456" + "789012:role/example\n", encoding="utf-8"
            )
            (root / "fixtures" / "bare_aws.txt").write_text(
                'account_id = "' + "987654" + '321098"\n', encoding="utf-8"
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
            aws_paths = {f.path.split(":", 1)[0] for f in findings if f.code == "HYGIENE_AWS_ACCOUNT"}
            self.assertIn("fixtures/aws.txt", aws_paths)
            self.assertIn("fixtures/bare_aws.txt", aws_paths)

    def test_hygiene_harness_cli_dep_scoped_allowlist_and_attribution_forbidden(self) -> None:
        tok = "co" + "dex"
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            # 1. Standalone product dependency reference is allowed ONLY on exact allowlisted paths.
            env_rel = f"tools/terminal-workbench/{tok}-agent.env"
            env_path = root / env_rel
            env_path.parent.mkdir(parents=True, exist_ok=True)
            env_path.write_text(f"EXTRA_AGENT_BIN={tok}\n", encoding="utf-8")

            # 2. Bare mentions outside the allowlist STILL fail with HYGIENE_ATTRIBUTION.
            (root / "fixtures" / "outside_bare.txt").write_text(
                f"made with {tok}\n", encoding="utf-8"
            )
            (root / "fixtures" / "outside_author.txt").write_text(
                f"{tok} wrote this helper.\n", encoding="utf-8"
            )

            # 3. Co-Authored-By, attribution phrases, and other brand tokens STILL fail even inside allowlisted paths!
            (root / "docs" / "guide" / "interactive-terminal.md").write_text(
                f"Co-Authored-By: {tok.capitalize()} <noreply@example.invalid>\n",
                encoding="utf-8",
            )
            (root / "docs" / "guide" / "testing.md").write_text(
                f"This file was generated by {tok}.\n",
                encoding="utf-8",
            )
            (root / "Makefile").write_text(
                "all:\n\t# " + "Cl" + "aude helper\n",
                encoding="utf-8",
            )

            findings = check_rules.check_hygiene(root)
            attr_paths = {f.path.split(":", 1)[0] for f in findings if f.code == "HYGIENE_ATTRIBUTION"}
            self.assertNotIn(env_rel, attr_paths)
            self.assertIn("fixtures/outside_bare.txt", attr_paths)
            self.assertIn("fixtures/outside_author.txt", attr_paths)
            self.assertIn("docs/guide/interactive-terminal.md", attr_paths)
            self.assertIn("docs/guide/testing.md", attr_paths)
            self.assertIn("Makefile", attr_paths)

    def test_bare_12_digit_aws_account_positive_and_negative_cases(self) -> None:
        # Positive matches: bare 12-digit IDs, ARNs, ECR hostnames, letter/dot/hyphen/Z-adjacent IDs.
        positives = [
            "123456" + "789012",
            "1234-" + "5678-" + "9012",
            "AWS_ACCOUNT=" + "001122" + "334455",
            'account: "' + "987654" + '321098"',
            "arn:aws:iam::" + "123456" + "789012:role/ops",
            "123456" + "789012.dkr.ecr.eu-central-1.amazonaws.com/repo:tag",
            "value=" + "206158" + "430209",  # 192 GiB + 1 byte is not an exact GiB multiple
            # Six required regression cases from #25-6 (bounded by digits only, not letters/dots/hyphens/Z):
            "prod" + "123456" + "789012",
            "id" + "123456" + "789012",
            "123456" + "789012" + "a",
            "." + "123456" + "789012",
            "acct-" + "1234-" + "5678-" + "9012",
            "123456" + "789012" + "Z",
            "202611" + "240530" + "Z",  # trailing Z must never exempt \d{12}Z
            "deadbeef" + "123456" + "789012",  # short hex prefix (<32 total hex) must still match
        ]
        for sample in positives:
            with self.subTest(positive=sample):
                self.assertTrue(
                    check_rules.line_has_aws_account(sample),
                    f"expected AWS account detector to match {sample!r}",
                )

        # Negative matches: >=32-hex SHA/trace digests, compact/RFC3339/Unix-ms timestamps, UUIDs, exact GiB.
        negatives = [
            "sha256:012345678901abcdef0123456789abcdef0123456789abcdef0123456789abcd",
            "commit 123456789012abcdef12345678901234567890ab",
            "trace=012345678901abcdef0123456789abcd",
            "timestamp=202611240530",
            "rfc3339=2026-11-24T05:30:00Z",
            "unix_ms=1732425600000",
            "uuid=550e8400-e29b-41d4-a716-446655440000",
            "uuid=00000000-0000-0000-0000-000000000001",
            "memFloorBytes=206158430208",
        ]
        for sample in negatives:
            with self.subTest(negative=sample):
                self.assertFalse(
                    check_rules.line_has_aws_account(sample),
                    f"unexpected AWS account false positive on {sample!r}",
                )

    def test_planted_unwrap_and_unsafe_rejected_by_clippy_while_test_unwrap_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clippy_plant(Path(tmp))
            clean_proc = _run_clippy(root)
            self.assertEqual(
                clean_proc.returncode,
                0,
                msg=f"expected clean plant (with test unwrap) to pass clippy:\n{clean_proc.stdout}{clean_proc.stderr}",
            )

            rs = root / "controller" / "crates" / "plant" / "src" / "lib.rs"
            original = rs.read_text(encoding="utf-8")

            # Non-test unwrap() must fail with clippy::unwrap_used / clippy::unwrap-used.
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
            unwrap_proc = _run_clippy(root)
            self.assertNotEqual(unwrap_proc.returncode, 0, msg="expected clippy to reject unwrap()")
            unwrap_out = unwrap_proc.stdout + unwrap_proc.stderr
            self.assertTrue(
                "clippy::unwrap_used" in unwrap_out or "clippy::unwrap-used" in unwrap_out,
                msg=f"expected unwrap_used diagnostic, got:\n{unwrap_out}",
            )
            self.assertIn("input.unwrap()", unwrap_out)

            # unsafe block must fail with unsafe_code forbid.
            rs.write_text(
                original.replace(
                    "#[cfg(test)]",
                    "pub fn planted_unsafe() {\n"
                    "    unsafe {}\n"
                    "}\n\n"
                    "#[cfg(test)]",
                    1,
                ),
                encoding="utf-8",
            )
            unsafe_proc = _run_clippy(root)
            self.assertNotEqual(unsafe_proc.returncode, 0, msg="expected rustc to forbid unsafe")
            unsafe_out = unsafe_proc.stdout + unsafe_proc.stderr
            self.assertIn("unsafe", unsafe_out)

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

        with tempfile.TemporaryDirectory() as tmp:
            plant = Path(tmp) / "prop-plant"
            (plant / "src").mkdir(parents=True)
            (plant / "Cargo.toml").write_text(
                "[package]\n"
                'name = "prop-plant"\n'
                'edition = "2024"\n'
                'version = "0.0.0"\n'
                'license = "LicenseRef-Proprietary"\n\n'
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
            self.assertIn("licenses FAILED", proc.stdout + proc.stderr)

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
            shutil.copy2(REPO_ROOT / "rust-toolchain.toml", plant / "rust-toolchain.toml")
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
            lock_proc = subprocess.run(
                [
                    "cargo",
                    "generate-lockfile",
                    "--manifest-path",
                    str(plant / "Cargo.toml"),
                ],
                cwd=plant,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                lock_proc.returncode,
                0,
                msg=f"cargo generate-lockfile failed:\n{lock_proc.stdout}{lock_proc.stderr}",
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
            shutil.copy2(REPO_ROOT / "rust-toolchain.toml", plant / "rust-toolchain.toml")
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
            lock_proc = subprocess.run(
                [
                    "cargo",
                    "generate-lockfile",
                    "--offline",
                    "--manifest-path",
                    str(plant / "Cargo.toml"),
                ],
                cwd=plant,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                lock_proc.returncode,
                0,
                msg=f"cargo generate-lockfile failed:\n{lock_proc.stdout}{lock_proc.stderr}",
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
            empty_proc = subprocess.run(
                ["make", "check-tests"], cwd=root, capture_output=True, text=True, check=False
            )
            self.assertEqual(empty_proc.returncode, 0, msg=empty_proc.stdout + empty_proc.stderr)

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

            self.assertIsNotNone(
                shutil.which("helm"),
                msg="pinned helm CLI must be installed in pre-ci environment",
            )

            chart_dir = root / "charts" / "boundary"
            (chart_dir / "Chart.yaml").write_text(
                "# Feature: WS1c\napiVersion: v2\nname: boundary\nversion: 0.1.0\n",
                encoding="utf-8",
            )
            (chart_dir / "templates" / "cm.yaml").write_text(
                "{{- /* Feature: WS1c */ -}}\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: sample\n",
                encoding="utf-8",
            )
            ok_proc = subprocess.run(
                ["make", "check-helm"], cwd=root, capture_output=True, text=True, check=False
            )
            self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stdout + ok_proc.stderr)

            (chart_dir / "templates" / "cm.yaml").write_text(
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Values.unclosed\n",
                encoding="utf-8",
            )
            bad_proc = subprocess.run(
                ["make", "check-helm"], cwd=root, capture_output=True, text=True, check=False
            )
            self.assertNotEqual(bad_proc.returncode, 0)

    def test_testing_doc_matches_repo_and_fails_with_ci_job_removed(self) -> None:
        self.assertEqual(check_rules.check_testing_doc(REPO_ROOT), [])
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            shutil.copy2(
                REPO_ROOT / ".github" / "workflows" / "kernel-live.yml",
                root / ".github" / "workflows" / "kernel-live.yml",
            )
            self.assertEqual(check_rules.check_testing_doc(root), [])
            doc = root / "docs" / "guide" / "testing.md"
            # Job name still present in Command (`make verify-kernel-live`) and prose, removed from CI job cell.
            doc.write_text(
                doc.read_text(encoding="utf-8").replace("| `verify-kernel-live` (", "| `omitted-job` ("),
                encoding="utf-8",
            )
            findings = check_rules.check_testing_doc(root)
            self.assertIn("TESTING_DOC_MISSING_CI_JOB", {f.code for f in findings})

    def test_testing_doc_fails_with_target_omitted_elsewhere_named_or_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            doc = root / "docs" / "guide" / "testing.md"
            original = doc.read_text(encoding="utf-8")
            # Target word still appears in prose/Command without `make kani-proofs`: must fail.
            doc.write_text(original.replace("`make kani-proofs`", "`scripts/kani-proofs.sh`"), encoding="utf-8")
            findings = check_rules.check_testing_doc(root)
            self.assertIn("TESTING_DOC_MISSING_TARGET", {f.code for f in findings})

            doc.write_text(
                original.replace("`make kani-proofs`", "`make kani-proofs`, `make ghost-target`"),
                encoding="utf-8",
            )
            findings_unknown = check_rules.check_testing_doc(root)
            self.assertIn("TESTING_DOC_UNKNOWN_TARGET", {f.code for f in findings_unknown})

    def test_testing_doc_fails_on_unparseable_workflow_and_missing_probe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            bad_wf = root / ".github" / "workflows" / "broken.yml"
            bad_wf.write_text("jobs: [unclosed\n", encoding="utf-8")
            findings = check_rules.check_testing_doc(root)
            self.assertIn("TESTING_DOC_WORKFLOW_INVALID", {f.code for f in findings})
            bad_wf.unlink()

            probe_dir = root / "harness" / "probes" / "unlisted_probe"
            probe_dir.mkdir(parents=True, exist_ok=True)
            (probe_dir / "__init__.py").write_text("# Feature: WS0b\n", encoding="utf-8")
            findings_probe = check_rules.check_testing_doc(root)
            self.assertIn("TESTING_DOC_MISSING_PROBE", {f.code for f in findings_probe})

    def test_ontology_deps_reconciled_with_deps_txt_and_root_only_cache_skip(self) -> None:
        dep_entries, dep_findings = check_rules.parse_deps_ledger(REPO_ROOT, date(2026, 12, 1))
        self.assertEqual(dep_findings, [])
        self.assertEqual(check_rules.check_ontology_deps(REPO_ROOT, dep_entries), [])

        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            (root / "ontology").mkdir(parents=True, exist_ok=True)
            (root / "ontology" / "requirements.txt").write_text(
                "unlistedpkg==1.0.0 --hash=sha256:" + ("a" * 64) + "\n",
                encoding="utf-8",
            )
            bad_findings = check_rules.check_ontology_deps(root, dep_entries)
            self.assertIn("DEP_UNLISTED", {f.code for f in bad_findings})

            # Missing or empty ontology/requirements.txt fails closed when ontology/ exists.
            (root / "ontology" / "requirements.txt").write_text("# empty\n", encoding="utf-8")
            empty_findings = check_rules.check_ontology_deps(root, dep_entries)
            self.assertIn("DEP_NOT_PINNED", {f.code for f in empty_findings})
            (root / "ontology" / "requirements.txt").unlink()
            missing_findings = check_rules.check_ontology_deps(root, dep_entries)
            self.assertIn("DEP_NOT_PINNED", {f.code for f in missing_findings})

            # Root .ontology-deps is ignored by hygiene, while nested .ontology-deps is still scanned.
            sample_arn = "arn:aws:iam::" + ("1234" * 3) + ":root\n"
            (root / ".ontology-deps").mkdir(parents=True, exist_ok=True)
            (root / ".ontology-deps" / "cache.txt").write_text(sample_arn, encoding="utf-8")
            self.assertEqual(check_rules.check_hygiene(root), [])
            nested = root / "docs" / ".ontology-deps"
            nested.mkdir(parents=True, exist_ok=True)
            (nested / "leaked.txt").write_text(sample_arn, encoding="utf-8")
            nested_findings = check_rules.check_hygiene(root)
            self.assertTrue(
                any(f.code == "HYGIENE_AWS_ACCOUNT" and "docs/.ontology-deps/leaked.txt" in f.path for f in nested_findings),
                nested_findings,
            )

    def test_python_deps_reconciled_with_deps_txt_and_root_only_cache_skip(self) -> None:
        dep_entries, dep_findings = check_rules.parse_deps_ledger(REPO_ROOT, date(2026, 12, 1))
        self.assertEqual(dep_findings, [])
        self.assertEqual(check_rules.check_python_deps(REPO_ROOT, dep_entries), [])

        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            tools_dir = root / "tools"
            tools_dir.mkdir(parents=True, exist_ok=True)
            req = tools_dir / "requirements.txt"

            # Unlisted package fails closed.
            req.write_text("unlistedpkg==1.0.0 --hash=sha256:" + ("a" * 64) + "\n", encoding="utf-8")
            self.assertIn("DEP_UNLISTED", {f.code for f in check_rules.check_python_deps(root, dep_entries)})

            # Version mismatch against deps.txt fails closed.
            req.write_text("pyyaml==6.0.1 --hash=sha256:" + ("a" * 64) + "\n", encoding="utf-8")
            self.assertIn("DEP_PIN_MISMATCH", {f.code for f in check_rules.check_python_deps(root, dep_entries)})

            # Missing hash, zero hash, duplicate hash, and empty file all fail closed.
            req.write_text("pyyaml==6.0.4\n", encoding="utf-8")
            self.assertIn("DEP_NOT_PINNED", {f.code for f in check_rules.check_python_deps(root, dep_entries)})
            req.write_text("pyyaml==6.0.4 --hash=sha256:" + ("0" * 64) + "\n", encoding="utf-8")
            self.assertIn("DEP_NOT_PINNED", {f.code for f in check_rules.check_python_deps(root, dep_entries)})
            req.write_text(
                "pyyaml==6.0.4 \\\n    --hash=sha256:" + ("a" * 64) + " \\\n    --hash=sha256:" + ("a" * 64) + "\n",
                encoding="utf-8",
            )
            self.assertIn("DEPS_DUPLICATE", {f.code for f in check_rules.check_python_deps(root, dep_entries)})
            req.write_text("# empty\n", encoding="utf-8")
            self.assertIn("DEP_NOT_PINNED", {f.code for f in check_rules.check_python_deps(root, dep_entries)})

            # Missing tools/requirements.txt fails closed when tools/check-rules/ exists (L1).
            req.unlink()
            (tools_dir / "check-rules").mkdir(parents=True, exist_ok=True)
            self.assertIn("DEP_NOT_PINNED", {f.code for f in check_rules.check_python_deps(root, dep_entries)})

            # Pip wheel pin is verified by check_python_deps even when ontology/ is absent (L2).
            req.write_text(
                "pyyaml==6.0.4 --hash=sha256:" + ("a" * 64) + "\n",
                encoding="utf-8",
            )
            (root / "Makefile").write_text("all:\n\t@true\n", encoding="utf-8")
            self.assertIn("DEP_NOT_PINNED", {f.code for f in check_rules.check_python_deps(root, dep_entries)})

            # Root .python-deps is ignored by hygiene, while nested .python-deps is still scanned.
            sample_arn = "arn:aws:iam::" + ("1234" * 3) + ":root\n"
            (root / ".python-deps").mkdir(parents=True, exist_ok=True)
            (root / ".python-deps" / "cache.txt").write_text(sample_arn, encoding="utf-8")
            self.assertEqual(check_rules.check_hygiene(root), [])
            nested = root / "docs" / ".python-deps"
            nested.mkdir(parents=True, exist_ok=True)
            (nested / "leaked.txt").write_text(sample_arn, encoding="utf-8")
            nested_findings = check_rules.check_hygiene(root)
            self.assertTrue(
                any(f.code == "HYGIENE_AWS_ACCOUNT" and "docs/.python-deps/leaked.txt" in f.path for f in nested_findings),
                nested_findings,
            )

    def test_makefile_kani_buildx_buildkit_pins_match_deps_txt(self) -> None:
        for var_name, mutated in (
            ("DENY_VERSION", "0.19.9"),
            ("HELM_VERSION", "3.21.9"),
            ("KANI_VERSION", "0.67.9"),
            ("BUILDX_VERSION", "0.38.9"),
            (
                "BUILDKIT_IMAGE",
                "docker.io/moby/buildkit:v0.34.0@sha256:0000000000000000000000000000000000000000000000000000000000000000",
            ),
        ):
            # 1. Mutating the pin fails closed with DEP_PIN_MISMATCH.
            with self.subTest(case="mutated", var=var_name), tempfile.TemporaryDirectory() as tmp:
                root = _create_clean_repo(Path(tmp))
                mk = root / "Makefile"
                updated = re.sub(
                    rf"^(export\s+{var_name}\s*=\s*).*$",
                    rf"\g<1>{mutated}",
                    mk.read_text(encoding="utf-8"),
                    flags=re.MULTILINE,
                )
                mk.write_text(updated, encoding="utf-8")
                findings = check_rules.run_all_checks(root, today=TEST_TODAY)
                self.assertIn("DEP_PIN_MISMATCH", {f.code for f in findings})

            # 2. Deleting the pin fails closed with DEP_NOT_PINNED.
            with self.subTest(case="deleted", var=var_name), tempfile.TemporaryDirectory() as tmp:
                root = _create_clean_repo(Path(tmp))
                mk = root / "Makefile"
                updated = re.sub(
                    rf"^export\s+{var_name}\s*=.*\n?",
                    "",
                    mk.read_text(encoding="utf-8"),
                    flags=re.MULTILINE,
                )
                mk.write_text(updated, encoding="utf-8")
                findings = check_rules.run_all_checks(root, today=TEST_TODAY)
                self.assertIn("DEP_NOT_PINNED", {f.code for f in findings})

            # 3. Appending a duplicate/overriding pin fails closed with DEP_PIN_MISMATCH.
            with self.subTest(case="duplicate", var=var_name), tempfile.TemporaryDirectory() as tmp:
                root = _create_clean_repo(Path(tmp))
                mk = root / "Makefile"
                mk.write_text(
                    mk.read_text(encoding="utf-8") + f"\n{var_name} = {mutated}\n",
                    encoding="utf-8",
                )
                findings = check_rules.run_all_checks(root, today=TEST_TODAY)
                self.assertIn("DEP_PIN_MISMATCH", {f.code for f in findings})

    def test_ocr_model_license_denylist_accepts_repo_and_rejects_planted_violations(self) -> None:
        # 1. Real repository passes cleanly (including fixtures/nc5-synthesis/workloads/ocr-models-manifest.json
        #    and deploy/ references containing `workspace-throwaway-host-marker`).
        self.assertEqual(check_rules.check_ocr_model_license_denylist(REPO_ROOT), [])

        valid_manifest = (
            REPO_ROOT
            / "fixtures"
            / "nc5-synthesis"
            / "workloads"
            / "ocr-models-manifest.json"
        ).read_text(encoding="utf-8")

        # 2. Planted banned models and licenses inside ocr-models-manifest.json fail closed.
        for label, needle, replacement, expected_code in (
            ("tableformer-v1-id", '"tableformer-v2"', '"tableformer-v1"', "OCR_MODEL_LICENSE_BANNED"),
            ("tableformer-bare-id", '"tableformer-v2"', '"tableformer"', "OCR_MODEL_LICENSE_BANNED"),
            ("openrail-m-license", '"Apache-2.0"', '"OpenRAIL-M"', "OCR_MODEL_LICENSE_BANNED"),
            ("marker-model", '"docling"', '"marker"', "OCR_MODEL_LICENSE_BANNED"),
            ("surya-model", '"pp-ocrv5-onnx"', '"surya-ocr"', "OCR_MODEL_LICENSE_BANNED"),
            ("mineru-model", '"pp-structure-v3"', '"mineru"', "OCR_MODEL_LICENSE_BANNED"),
            (
                "tier2-autocommit",
                '"localOciPath": "/opt/ocr-models/olmocr-2-7b-1025/weights.safetensors",\n      "autoCommitNumeric": false',
                '"localOciPath": "/opt/ocr-models/olmocr-2-7b-1025/weights.safetensors",\n      "autoCommitNumeric": true',
                "OCR_MODEL_MANIFEST_INVALID",
            ),
            (
                "remote-model-uri",
                '"/opt/ocr-models/docling/weights.bin"',
                '"https://huggingface.co/example/docling.bin"',
                "OCR_MODEL_MANIFEST_INVALID",
            ),
            (
                "placeholder-sha256",
                '"969a4c9a1c77d6bbe713f64a7c46eec4b664fb4349f39f9097ba69545b2777f1"',
                '"0000000000000000000000000000000000000000000000000000000000000000"',
                "OCR_MODEL_MANIFEST_INVALID",
            ),
            (
                "bool-tier",
                '"tier": 1,',
                '"tier": true,',
                "OCR_MODEL_MANIFEST_INVALID",
            ),
            (
                "unknown-key-smuggling-banned-model",
                '"verifyDigestsOnBoot": true,',
                '"verifyDigestsOnBoot": true,\n  "fallbackModels": [{"modelId": "marker-pdf"}],',
                "OCR_MODEL_LICENSE_BANNED",
            ),
        ):
            with self.subTest(manifest_case=label), tempfile.TemporaryDirectory() as tmp:
                root = _create_clean_repo(Path(tmp))
                mpath = root / "fixtures" / "nc5-test" / "workloads" / "ocr-models-manifest.json"
                mpath.parent.mkdir(parents=True, exist_ok=True)
                self.assertIn(needle, valid_manifest)
                mpath.write_text(valid_manifest.replace(needle, replacement, 1), encoding="utf-8")
                findings = check_rules.check_ocr_model_license_denylist(root)
                self.assertIn(
                    expected_code,
                    {f.code for f in findings},
                    msg=f"expected {expected_code} for {label}, got {findings}",
                )

        # 3. Planted banned package/model/license tokens (including underscore spellings) in
        #    deploy/charts/ontology fail closed, while benign `workspace-throwaway-host-marker`,
        #    `tableformer-v2`, and Rust `if marker == x` pass.
        for label, rel_path, content in (
            ("deploy-marker-pdf", "deploy/ocr/requirements.txt", "marker-pdf==1.0.0\n"),
            ("deploy-marker-underscore", "deploy/ocr/import.py", "import marker_pdf\n"),
            ("deploy-surya", "deploy/ocr/requirements.txt", "surya-ocr==0.9.0\n"),
            ("deploy-surya-underscore", "deploy/ocr/import.py", "import surya_ocr\n"),
            ("deploy-mineru", "deploy/ocr/requirements.txt", "magic-pdf==1.0.0\n"),
            ("deploy-magic-underscore", "deploy/ocr/import.py", "import magic_pdf\n"),
            ("chart-tableformer-v1", "charts/boundary/templates/cm.yaml", "model: tableformer-v1.0\n"),
            ("chart-docling-tableformer-v1", "charts/boundary/templates/cm.yaml", "model: docling_tableformer_v1\n"),
            ("ontology-openrail", "ontology/requirements.txt", "# license: OpenRAIL-M\n"),
        ):
            with self.subTest(artifact_case=label), tempfile.TemporaryDirectory() as tmp:
                root = _create_clean_repo(Path(tmp))
                target = root / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
                findings = check_rules.check_ocr_model_license_denylist(root)
                self.assertIn(
                    "OCR_MODEL_LICENSE_BANNED",
                    {f.code for f in findings},
                    msg=f"expected OCR_MODEL_LICENSE_BANNED for {label}, got {findings}",
                )

        with tempfile.TemporaryDirectory() as tmp:
            root = _create_clean_repo(Path(tmp))
            benign = root / "deploy" / "ok.yaml"
            benign.parent.mkdir(parents=True, exist_ok=True)
            benign.write_text(
                "name: workspace-throwaway-host-marker\nmodel: tableformer-v2\nlicense: Apache-2.0\n",
                encoding="utf-8",
            )
            benign_rs = root / "controller" / "crates" / "sample-crate" / "src" / "marker_check.rs"
            benign_rs.write_text(
                "//! Feature: WS0b\npub fn eq(marker: u8, expected: u8) -> bool { if marker == expected { true } else { false } }\n",
                encoding="utf-8",
            )
            self.assertEqual(check_rules.check_ocr_model_license_denylist(root), [])


if __name__ == "__main__":
    unittest.main()
