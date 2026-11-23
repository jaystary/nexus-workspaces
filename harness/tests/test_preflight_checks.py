# Feature: WS0c
"""Schema, read-only invariant, doc-parity, hygiene, and planted-fault tests for host preflight checks."""

from __future__ import annotations

import copy
import json
import re
import shlex
import unittest
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = REPO_ROOT / "harness" / "preflight-checks.schema.json"
CHECKS_PATH = REPO_ROOT / "harness" / "preflight-checks.yaml"
DOC_PATH = REPO_ROOT / "docs" / "host-prerequisites.md"
SELF_PATH = Path(__file__).resolve()

REQUIRED_HOST_IDS = frozenset(
    {
        "U7",
        "U8",
        "U13",
        "U15",
        "U16",
        "U18",
        "U21",
        "U22",
        "U23",
        "U24",
        "W13",
        "W17",
        "W30",
        "W41",
        "W42",
    }
)

ALLOWED_VERBS = frozenset({"get", "list", "head", "query"})
ALLOWED_KUBECTL_SUBCOMMANDS = frozenset({"get", "describe", "version", "api-resources", "api-versions"})
KUBECTL_VALUE_FLAGS = frozenset(
    {
        "-n",
        "--namespace",
        "--context",
        "--kubeconfig",
        "--cluster",
        "--user",
        "--server",
        "-s",
        "--certificate-authority",
        "--client-certificate",
        "--client-key",
        "--token",
        "-o",
        "--output",
        "-l",
        "--selector",
        "--field-selector",
    }
)
ALLOWED_AWS_ACTION_PREFIXES = ("describe-", "list-", "get-")
AWS_GLOBAL_VALUE_FLAGS = frozenset(
    {
        "--region",
        "--profile",
        "--output",
        "--endpoint-url",
        "--ca-bundle",
        "--cli-read-timeout",
        "--cli-connect-timeout",
    }
)
FORBIDDEN_CURL_FLAGS = frozenset(
    {
        "-d",
        "--data",
        "--data-raw",
        "--data-binary",
        "--data-urlencode",
        "-F",
        "--form",
        "-T",
        "--upload-file",
        "-k",
        "--insecure",
    }
)
FORBIDDEN_CURL_SHORT_VALUE_PREFIXES = ("-d", "-F", "-T")
ALLOWED_CURL_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
SHELL_CONTROL_TOKENS = frozenset({";", "|", "||", "&&", "&", ">", ">>", "<", "<<", "$(", "`"})
PLACEHOLDER_RE = re.compile(r"\{\{([a-zA-Z][a-zA-Z0-9._-]*)\}\}")

# Hygiene patterns constructed without embedding raw forbidden literals in source.
HYGIENE_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws-account-id", re.compile(r"(?<![0-9a-fA-F])\d{12}(?![0-9a-fA-F])")),
    ("home-path", re.compile(r"/(?:Us" + r"ers|ho" + r"me)/[A-Za-z0-9._-]+")),
    ("legacy-cell-name", re.compile(r"\bbau-eu-[a-z0-9-]+\b|\bCell\s+0[1-9]\b")),
    ("legacy-domain", re.compile(r"\bfab" + r"rik\.example\.org\b")),
    (
        "ai-attribution",
        re.compile(
            r"(?i)\b(?:co-authored-" + r"by|generated\s+by|anthro" + r"pic|open" + r"ai|clau" + r"de|o" + r"pus|son" + r"net|gem" + r"ini|cod" + r"ex)\b"
        ),
    ),
    ("secret-literal", re.compile(r"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY)\b")),
)


def load_schema() -> dict[str, Any]:
    with SCHEMA_PATH.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def load_checks() -> dict[str, Any]:
    with CHECKS_PATH.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        raise ValueError("preflight-checks.yaml must load as a mapping")
    return data


def collect_object_schemas_without_strict_additional_properties(
    node: Any, path: str = "$"
) -> list[str]:
    violations: list[str] = []
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            violations.append(path)
        for key, value in node.items():
            violations.extend(
                collect_object_schemas_without_strict_additional_properties(value, f"{path}.{key}")
            )
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            violations.extend(
                collect_object_schemas_without_strict_additional_properties(item, f"{path}[{idx}]")
            )
    return violations


def validate_readonly_command(command: str) -> list[str]:
    errors: list[str] = []
    for bad in ("|", ";", "&&", ">", "<", "`", "$("):
        if bad in command:
            errors.append(f"forbidden shell operator or redirection {bad!r} in command: {command}")

    try:
        tokens = shlex.split(command)
    except ValueError as exc:
        return [f"unparseable command {command!r}: {exc}"]

    if not tokens:
        return ["empty probe command"]

    for tok in tokens:
        if tok in SHELL_CONTROL_TOKENS:
            errors.append(f"forbidden shell control token {tok!r}")

    binary = tokens[0]
    args = tokens[1:]

    if binary == "kubectl":
        subcmd = None
        skip_next = False
        for tok in args:
            if skip_next:
                skip_next = False
                continue
            if tok in KUBECTL_VALUE_FLAGS:
                skip_next = True
                continue
            if tok.startswith("-"):
                continue
            subcmd = tok
            break
        if subcmd not in ALLOWED_KUBECTL_SUBCOMMANDS:
            errors.append(f"kubectl subcommand {subcmd!r} is not in read-only allowlist")
    elif binary == "aws":
        positional: list[str] = []
        skip_next = False
        for tok in args:
            if skip_next:
                skip_next = False
                continue
            if tok in AWS_GLOBAL_VALUE_FLAGS:
                skip_next = True
                continue
            if tok.startswith("-"):
                continue
            positional.append(tok)
            if len(positional) == 2:
                break
        if len(positional) < 2:
            errors.append(f"aws command missing service/action: {command}")
        else:
            action = positional[1]
            if not action.startswith(ALLOWED_AWS_ACTION_PREFIXES):
                errors.append(f"aws action {action!r} is not read-only")
    elif binary == "curl":
        idx = 0
        while idx < len(args):
            tok = args[idx]
            flag_name = tok.split("=", 1)[0]
            if flag_name in FORBIDDEN_CURL_FLAGS:
                errors.append(f"forbidden curl flag {flag_name!r}")
            elif any(tok.startswith(p) and len(tok) > len(p) for p in FORBIDDEN_CURL_SHORT_VALUE_PREFIXES):
                errors.append(f"forbidden curl short flag with attached value {tok!r}")
            elif tok.startswith("-") and not tok.startswith("--") and "k" in tok[1:]:
                errors.append(f"forbidden combined curl insecure flag {tok!r}")
            if tok in {"-X", "--request"}:
                if idx + 1 >= len(args) or args[idx + 1].upper() not in ALLOWED_CURL_METHODS:
                    method = args[idx + 1] if idx + 1 < len(args) else "<missing>"
                    errors.append(f"forbidden curl HTTP method {method!r}")
                idx += 2
                continue
            if tok.startswith("-X") and len(tok) > 2:
                method = tok[2:].upper()
                if method not in ALLOWED_CURL_METHODS:
                    errors.append(f"forbidden curl HTTP method {method!r}")
            if tok.startswith("--request="):
                method = tok.split("=", 1)[1].upper()
                if method not in ALLOWED_CURL_METHODS:
                    errors.append(f"forbidden curl HTTP method {method!r}")
            idx += 1
    else:
        errors.append(f"unsupported probe binary {binary!r}; expected kubectl, aws, or curl")

    return errors


def validate_preflight_dataset(data: dict[str, Any], schema: dict[str, Any]) -> list[str]:
    errors: list[str] = []

    validator = Draft202012Validator(schema)
    for err in sorted(validator.iter_errors(data), key=lambda e: list(e.path)):
        loc = ".".join(str(p) for p in err.path) or "$"
        errors.append(f"schema error at {loc}: {err.message}")

    checks = data.get("checks")
    if not isinstance(checks, list):
        return errors

    seen_ids: set[str] = set()
    covered_reqs: set[str] = set()

    for idx, check in enumerate(checks):
        if not isinstance(check, dict):
            continue
        cid = check.get("id")
        if isinstance(cid, str):
            if cid in seen_ids:
                errors.append(f"duplicate check id: {cid}")
            seen_ids.add(cid)

        reqs = check.get("requirements", [])
        if isinstance(reqs, list):
            for req in reqs:
                if isinstance(req, str):
                    covered_reqs.add(req)

        probe = check.get("probe")
        if isinstance(probe, dict):
            verb = probe.get("verb")
            if verb not in ALLOWED_VERBS:
                errors.append(f"check[{idx}] ({cid}): mutating or unknown verb {verb!r}")
            if probe.get("readOnly") is not True:
                errors.append(f"check[{idx}] ({cid}): probe.readOnly must be true")
            cmd = probe.get("command")
            if isinstance(cmd, str):
                for cmd_err in validate_readonly_command(cmd):
                    errors.append(f"check[{idx}] ({cid}): {cmd_err}")
                used_params = set(PLACEHOLDER_RE.findall(cmd))
                declared_params = set(probe.get("parameters", []))
                if used_params != declared_params:
                    errors.append(
                        f"check[{idx}] ({cid}): command placeholders {sorted(used_params)} "
                        f"!= probe.parameters {sorted(declared_params)}"
                    )

    missing_reqs = sorted(REQUIRED_HOST_IDS - covered_reqs)
    if missing_reqs:
        errors.append(f"missing required U*/W* host coverage: {missing_reqs}")

    declared_required = set(data.get("requiredCoverage", []))
    missing_declared = sorted(REQUIRED_HOST_IDS - declared_required)
    if missing_declared:
        errors.append(f"requiredCoverage missing required IDs: {missing_declared}")

    return errors


def parse_doc_traceability(doc_text: str) -> tuple[dict[str, set[str]], set[str]]:
    """Parse Section 3 traceability tables from docs/host-prerequisites.md."""
    req_to_checks: dict[str, set[str]] = {}
    doc_check_ids: set[str] = set()

    in_req_table = False
    in_extra_table = False
    for raw_line in doc_text.splitlines():
        line = raw_line.strip()
        if line.startswith("| Req / Fact |"):
            in_req_table = True
            in_extra_table = False
            continue
        if line.startswith("| Check ID |"):
            in_extra_table = True
            in_req_table = False
            continue
        if not line.startswith("|"):
            in_req_table = False
            in_extra_table = False
            continue
        if set(line.replace("|", "").replace("-", "").replace(":", "").strip()) == set():
            continue

        cells = [c.strip() for c in line.strip("|").split("|")]
        if in_req_table and len(cells) >= 4:
            req_match = re.fullmatch(r"`((?:U|W)[1-9][0-9]*)`", cells[0])
            if req_match:
                req_id = req_match.group(1)
                cids = set(re.findall(r"`([a-z][a-z0-9-]{2,62})`", cells[3]))
                req_to_checks[req_id] = cids
                doc_check_ids.update(cids)
        elif in_extra_table and len(cells) >= 3:
            cid_match = re.fullmatch(r"`([a-z][a-z0-9-]{2,62})`", cells[0])
            if cid_match:
                doc_check_ids.add(cid_match.group(1))

    return req_to_checks, doc_check_ids


def validate_doc_parity(doc_text: str, data: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    req_to_checks, doc_check_ids = parse_doc_traceability(doc_text)

    yaml_checks = {c["id"]: c for c in data["checks"]}
    yaml_check_ids = set(yaml_checks.keys())

    missing_in_doc = sorted(yaml_check_ids - doc_check_ids)
    extra_in_doc = sorted(doc_check_ids - yaml_check_ids)
    if missing_in_doc:
        errors.append(f"check IDs in YAML missing from docs/host-prerequisites.md tables: {missing_in_doc}")
    if extra_in_doc:
        errors.append(f"check IDs in docs/host-prerequisites.md missing from YAML: {extra_in_doc}")

    missing_doc_reqs = sorted(REQUIRED_HOST_IDS - set(req_to_checks.keys()))
    if missing_doc_reqs:
        errors.append(f"required U*/W* IDs missing from doc traceability table: {missing_doc_reqs}")

    for req_id in sorted(REQUIRED_HOST_IDS):
        yaml_mapped = {cid for cid, c in yaml_checks.items() if req_id in c["requirements"]}
        doc_mapped = req_to_checks.get(req_id, set())
        if yaml_mapped != doc_mapped:
            errors.append(
                f"traceability mismatch for {req_id}: doc={sorted(doc_mapped)} yaml={sorted(yaml_mapped)}"
            )

    return errors


def check_hygiene(text: str, label: str) -> list[str]:
    findings: list[str] = []
    for rule_name, pattern in HYGIENE_RULES:
        for match in pattern.finditer(text):
            findings.append(f"{label}: hygiene violation ({rule_name}): {match.group(0)!r}")
    return findings


class TestPreflightChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = load_schema()
        cls.data = load_checks()
        cls.doc_text = DOC_PATH.read_text(encoding="utf-8")

    def test_schema_valid_draft_2020_12_and_strict(self) -> None:
        Draft202012Validator.check_schema(self.schema)
        self.assertEqual(
            self.schema.get("$schema"),
            "https://json-schema.org/draft/2020-12/schema",
        )
        violations = collect_object_schemas_without_strict_additional_properties(self.schema)
        self.assertEqual(violations, [], f"object schemas missing additionalProperties: false -> {violations}")

    def test_preflight_yaml_passes_all_invariants(self) -> None:
        errors = validate_preflight_dataset(self.data, self.schema)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_doc_and_yaml_traceability_1_to_1_parity(self) -> None:
        errors = validate_doc_parity(self.doc_text, self.data)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_all_ws0c_files_pass_hygiene(self) -> None:
        targets = (DOC_PATH, CHECKS_PATH, SCHEMA_PATH, SELF_PATH)
        all_findings: list[str] = []
        for path in targets:
            all_findings.extend(check_hygiene(path.read_text(encoding="utf-8"), path.name))
        self.assertEqual(all_findings, [], "\n".join(all_findings))
        first_line = SELF_PATH.read_text(encoding="utf-8").splitlines()[0]
        self.assertEqual(first_line, "# Feature: WS0c")

    # --- Planted-fault tests ---

    def test_planted_fault_invalid_schema_extra_property_rejected(self) -> None:
        broken = copy.deepcopy(self.data)
        broken["checks"][0]["unexpectedField"] = "boom"
        errors = validate_preflight_dataset(broken, self.schema)
        self.assertTrue(any("Additional properties are not allowed" in e for e in errors), errors)

    def test_planted_fault_invalid_schema_bad_category_and_readonly_false_rejected(self) -> None:
        broken = copy.deepcopy(self.data)
        broken["checks"][0]["category"] = "nonexistent-category"
        broken["checks"][0]["probe"]["readOnly"] = False
        errors = validate_preflight_dataset(broken, self.schema)
        self.assertTrue(any("nonexistent-category" in e for e in errors), errors)
        self.assertTrue(any("readOnly" in e for e in errors), errors)

    def test_planted_fault_missing_required_requirement_id_rejected(self) -> None:
        broken = copy.deepcopy(self.data)
        for check in broken["checks"]:
            check["requirements"] = [r for r in check["requirements"] if r != "U23"]
        errors = validate_preflight_dataset(broken, self.schema)
        self.assertTrue(any("U23" in e and "missing required" in e for e in errors), errors)

    def test_planted_fault_duplicate_check_id_rejected(self) -> None:
        broken = copy.deepcopy(self.data)
        dup = copy.deepcopy(broken["checks"][0])
        broken["checks"].append(dup)
        errors = validate_preflight_dataset(broken, self.schema)
        self.assertTrue(any("duplicate check id" in e for e in errors), errors)

    def test_planted_fault_mutating_verb_rejected(self) -> None:
        for bad_verb in ("apply", "delete", "patch", "create"):
            with self.subTest(verb=bad_verb):
                broken = copy.deepcopy(self.data)
                broken["checks"][0]["probe"]["verb"] = bad_verb
                errors = validate_preflight_dataset(broken, self.schema)
                self.assertTrue(
                    any("schema error" in e and "verb" in e for e in errors),
                    f"schema failed to reject verb {bad_verb}: {errors}",
                )
                self.assertTrue(
                    any("mutating or unknown verb" in e for e in errors),
                    f"semantic validator failed to reject verb {bad_verb}: {errors}",
                )

    def test_planted_fault_mutating_command_with_get_verb_rejected(self) -> None:
        sneaky_commands = [
            "kubectl -n kube-system delete pod target-pod",
            "kubectl apply -f manifest.yaml",
            "curl -fsS -X POST https://example.org/mutate",
            "curl -fsS -XPOST https://example.org/mutate",
            "curl -fsS --data 'x=1' https://example.org/mutate",
            "curl -fsS -k https://example.org/insecure",
            "aws ec2 create-snapshot --volume-id vol-01234567",
            "aws --region eu-central-1 ec2 create-snapshot --volume-id vol-01234567",
            "kubectl get nodes > output.txt",
        ]
        for bad_cmd in sneaky_commands:
            with self.subTest(command=bad_cmd):
                broken = copy.deepcopy(self.data)
                broken["checks"][0]["probe"]["verb"] = "get"
                broken["checks"][0]["probe"]["command"] = bad_cmd
                broken["checks"][0]["probe"]["parameters"] = []
                # Verify both JSON Schema and semantic parser reject it.
                schema_errors = list(Draft202012Validator(self.schema).iter_errors(broken))
                self.assertTrue(schema_errors, f"JSON Schema failed to reject: {bad_cmd}")
                cmd_errors = validate_readonly_command(bad_cmd)
                self.assertTrue(cmd_errors, f"command validator failed to reject: {bad_cmd}")

    def test_planted_fault_placeholder_mismatch_rejected(self) -> None:
        broken = copy.deepcopy(self.data)
        broken["checks"][0]["probe"]["command"] = "kubectl get node {{node.name}}"
        broken["checks"][0]["probe"]["parameters"] = []
        errors = validate_preflight_dataset(broken, self.schema)
        self.assertTrue(any("placeholders" in e for e in errors), errors)

    def test_planted_fault_doc_parity_drift_rejected(self) -> None:
        drifted_doc = self.doc_text.replace("`k8s-pod-security-admission`", "`wrong-check-id`")
        errors = validate_doc_parity(drifted_doc, self.data)
        self.assertTrue(any("traceability mismatch for U7" in e for e in errors), errors)

    def test_planted_fault_hygiene_violations_rejected(self) -> None:
        samples = [
            ("aws-account-id", "account " + "123456" + "789012"),
            ("home-path", "/" + "Users" + "/alice/repo"),
            ("legacy-cell-name", "cluster " + "bau-eu-" + "central-1-01"),
            ("legacy-domain", "label " + "fabrik." + "example.org/stream"),
            ("ai-attribution", "Co-Authored-" + "By: Model"),
        ]
        for expected_rule, text in samples:
            with self.subTest(rule=expected_rule):
                findings = check_hygiene(text, "synthetic")
                self.assertTrue(
                    any(expected_rule in f for f in findings),
                    f"hygiene checker missed {expected_rule}: {findings}",
                )


if __name__ == "__main__":
    unittest.main()
