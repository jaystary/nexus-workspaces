#!/usr/bin/env python3
# Feature: WS1b
"""Schema meta-validation, fixture verification, W7/W18/W21 proofs, and weakening tests."""

from __future__ import annotations

import copy
from datetime import date, datetime
import json
from pathlib import Path
import re
from typing import Any
import unittest

import jsonschema
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS_DIR = REPO_ROOT / "schemas"
FIXTURES_DIR = REPO_ROOT / "fixtures"

DRAFT_2020_12_URI = "https://json-schema.org/draft/2020-12/schema"

EXPECTED_SCHEMAS: frozenset[str] = frozenset(
    {
        "installation.schema.json",
        "stream.schema.json",
        "tombstones.schema.json",
        "contracts/identity.schema.json",
        "contracts/git.schema.json",
        "contracts/delivery.schema.json",
        "contracts/registry.schema.json",
    }
)

W7_FORBIDDEN_RE = re.compile(
    r"(?<![a-z0-9])(?:nordwerk|suedlicht|lagerplanung|versand|abrechnung|werkstatt|pruefstand|"
    r"harbor-ops|beacon-lab|compass-dr|lantern-dev|anchor-old)(?![a-z0-9])",
    re.IGNORECASE,
)

# Lookarounds and numeric backreferences are forbidden so patterns stay portable across validators.
UNPORTABLE_REGEX_RE = re.compile(r"\(\?[=!<]|\\[1-9]")


def load_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise AssertionError(f"{path} must decode to a JSON object")
    return data


def assert_json_compatible_yaml(node: Any, path: Path) -> None:
    """Ensures YAML decoded without YAML-1.1 date/datetime scalars or non-string map keys (D20)."""
    if isinstance(node, (date, datetime)):
        raise AssertionError(f"{path} contains unquoted YAML 1.1 date/timestamp scalar: {node!r}")
    if isinstance(node, dict):
        for key, value in node.items():
            if not isinstance(key, str):
                raise AssertionError(f"{path} contains non-string mapping key: {key!r}")
            assert_json_compatible_yaml(value, path)
    elif isinstance(node, list):
        for item in node:
            assert_json_compatible_yaml(item, path)


def load_yaml(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise AssertionError(f"{path} must decode to a YAML mapping")
    assert_json_compatible_yaml(data, path)
    return data


def find_object_nodes_without_additional_properties_false(
    node: Any, path: str = "$"
) -> list[str]:
    """Returns JSONPath-like pointers for object schemas missing `additionalProperties: false`."""
    missing: list[str] = []
    if isinstance(node, dict):
        is_object_schema = (
            node.get("type") == "object"
            or "properties" in node
            or "patternProperties" in node
        )
        # Only skip pure if/then/else condition fragments that constrain sibling properties of a closed parent.
        is_condition_fragment = (
            node.get("type") is None
            and path.endswith((".if", ".then", ".else"))
            and "properties" in node
            and "additionalProperties" not in node
        )
        if is_object_schema and not is_condition_fragment:
            if node.get("additionalProperties") is not False:
                missing.append(path)

        for key, value in node.items():
            if key in {"properties", "patternProperties", "$defs"} and isinstance(value, dict):
                for sub_key, sub_val in value.items():
                    missing.extend(
                        find_object_nodes_without_additional_properties_false(
                            sub_val, f"{path}.{key}.{sub_key}"
                        )
                    )
            elif key in {"allOf", "anyOf", "oneOf"} and isinstance(value, list):
                for idx, item in enumerate(value):
                    missing.extend(
                        find_object_nodes_without_additional_properties_false(
                            item, f"{path}.{key}[{idx}]"
                        )
                    )
            elif key in {"items", "if", "then", "else", "not", "contains"}:
                missing.extend(
                    find_object_nodes_without_additional_properties_false(
                        value, f"{path}.{key}"
                    )
                )
    return missing


def collect_object_node_paths(node: Any, path: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    """Returns mutation paths to every dict node explicitly setting `additionalProperties: false`."""
    found: list[tuple[Any, ...]] = []
    if isinstance(node, dict):
        if node.get("additionalProperties") is False:
            found.append(path)
        for key, value in node.items():
            found.extend(collect_object_node_paths(value, path + (key,)))
    elif isinstance(node, list):
        for idx, value in enumerate(node):
            found.extend(collect_object_node_paths(value, path + (idx,)))
    return found


def strip_all_additional_properties_false(node: Any) -> Any:
    """Deep-copies a schema and removes every `additionalProperties: false` constraint."""
    cloned = copy.deepcopy(node)

    def _strip(cur: Any) -> None:
        if isinstance(cur, dict):
            if cur.get("additionalProperties") is False:
                del cur["additionalProperties"]
            for val in cur.values():
                _strip(val)
        elif isinstance(cur, list):
            for val in cur:
                _strip(val)

    _strip(cloned)
    return cloned


def iter_regex_patterns(node: Any, path: str = "$") -> list[tuple[str, str]]:
    """Collects all `pattern` and `patternProperties` regexes in a schema."""
    found: list[tuple[str, str]] = []
    if isinstance(node, dict):
        if isinstance(node.get("pattern"), str):
            found.append((f"{path}.pattern", node["pattern"]))
        if isinstance(node.get("patternProperties"), dict):
            for pat, sub in node["patternProperties"].items():
                found.append((f"{path}.patternProperties[{pat!r}]", pat))
                found.extend(iter_regex_patterns(sub, f"{path}.patternProperties[{pat!r}]"))
        for key, val in node.items():
            if key == "patternProperties":
                continue
            found.extend(iter_regex_patterns(val, f"{path}.{key}"))
    elif isinstance(node, list):
        for idx, val in enumerate(node):
            found.extend(iter_regex_patterns(val, f"{path}[{idx}]"))
    return found


def extract_vocabulary(fixture_dir: Path) -> set[str]:
    """Extracts invented installation, Factory, Stream, service, and provider names."""
    vocab: set[str] = set()
    inst = load_yaml(fixture_dir / "installation.yaml")["installation"]
    vocab.update(
        {
            inst["name"],
            inst["factory"],
            inst["labelPrefix"],
            inst["entry"]["gateway"],
            inst["entry"]["dataPlaneNamespace"],
            inst["entry"]["domain"],
            inst["core"]["kernel"]["service"],
            inst["core"]["gateway"]["service"],
            inst["core"]["telemetry"]["service"],
            inst["core"]["kernelAudience"],
            inst["core"]["trustDomain"],
            inst["core"]["kernelSpiffeId"],
            inst["core"]["controllerSpiffeId"],
            inst["core"]["spiffeTrustBundleConfigMap"],
            inst["core"]["metricsQuery"],
            inst["identity"]["issuer"],
            inst["identity"]["adminUrl"],
            inst["identity"]["tokenProxyPath"],
            inst["identity"]["groupClaim"],
            inst["git"]["declarationRepo"],
            inst["git"]["apiUrl"],
            inst["git"]["provider"],
            inst["git"]["statusContext"],
            inst["delivery"]["namespace"],
            inst["controller"]["namespace"],
            inst["controller"]["serviceAccount"],
            inst["controller"]["identityClientId"],
            inst["controller"]["webhookSecretName"],
            inst["registry"]["url"],
            inst["host"]["cniPolicyKind"],
            inst["host"]["dns"]["namespace"],
            inst["storage"]["controlPlaneClass"],
            inst["storage"]["volumeSnapshotClass"],
            inst["pools"]["own"]["nodeClass"],
            inst["pools"]["own"]["sandboxedNodeClass"],
            inst["runtimes"]["sandboxed"],
            inst["hostedModelClearance"],
        }
    )
    if "service" in inst["identity"]:
        vocab.add(inst["identity"]["service"])
    for kind_cfg in inst["core"]["usageKinds"].values():
        vocab.add(kind_cfg["name"])
        vocab.add(kind_cfg["unit"])
    vocab.update(inst["delivery"]["catalogSources"])
    vocab.update(inst["sizes"].keys())
    vocab.update(inst["runtimes"]["allowed"])
    vocab.update(inst["dataClasses"])
    for ring_pin in inst["rings"].values():
        vocab.add(ring_pin["vclusterChart"])
        vocab.add(ring_pin["boundaryChart"])
        vocab.update(ring_pin["images"].values())

    tombstones = load_yaml(fixture_dir / "tombstones.yaml")["tombstones"]
    vocab.update(tombstones)

    for stream_path in sorted((fixture_dir / "streams").glob("*.yaml")):
        stream = load_yaml(stream_path)["stream"]
        vocab.add(stream["name"])
        if "delivery" in stream:
            vocab.add(stream["delivery"]["repo"])
        for offer in stream["offers"]:
            vocab.add(offer["namespace"])
            vocab.add(offer["service"])
        for reach in stream["reaches"]:
            vocab.add(reach["stream"])
            vocab.add(reach["service"])

    for contract_path in sorted((fixture_dir / "contracts").glob("*.yaml")):
        contract = load_yaml(contract_path)
        vocab.add(contract["provider"])

    return vocab


class SchemaSuiteTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schemas: dict[str, dict[str, Any]] = {}
        cls.validators: dict[str, jsonschema.Draft202012Validator] = {}
        for rel in sorted(EXPECTED_SCHEMAS):
            schema = load_json(SCHEMAS_DIR / rel)
            cls.schemas[rel] = schema
            cls.validators[rel] = jsonschema.Draft202012Validator(schema)

    def _validate_def(self, schema_rel: str, def_name: str, payload: Any) -> list[str]:
        base = self.schemas[schema_rel]
        subschema = {
            "$schema": DRAFT_2020_12_URI,
            "$defs": base["$defs"],
            "$ref": f"#/$defs/{def_name}",
        }
        validator = jsonschema.Draft202012Validator(subschema)
        return [err.message for err in validator.iter_errors(payload)]

    def test_all_schemas_present_and_meta_valid(self) -> None:
        discovered = {
            path.relative_to(SCHEMAS_DIR).as_posix()
            for path in SCHEMAS_DIR.rglob("*.schema.json")
        }
        self.assertEqual(discovered, EXPECTED_SCHEMAS)

        for rel, schema in self.schemas.items():
            with self.subTest(schema=rel):
                self.assertEqual(schema.get("$schema"), DRAFT_2020_12_URI)
                jsonschema.Draft202012Validator.check_schema(schema)
                raw = (SCHEMAS_DIR / rel).read_text(encoding="utf-8")
                self.assertIsNone(
                    W7_FORBIDDEN_RE.search(raw),
                    f"{rel} must not contain installation/Factory/Stream names (W7)",
                )
                for ptr, pat in iter_regex_patterns(schema):
                    self.assertIsNone(
                        UNPORTABLE_REGEX_RE.search(pat),
                        f"{rel} {ptr} uses non-portable regex feature: {pat}",
                    )
                    re.compile(pat)

    def test_all_object_schemas_enforce_additional_properties_false(self) -> None:
        for rel, schema in self.schemas.items():
            with self.subTest(schema=rel):
                missing = find_object_nodes_without_additional_properties_false(schema)
                self.assertEqual(
                    missing,
                    [],
                    f"{rel} has object schema nodes missing additionalProperties: false: {missing}",
                )

    def test_valid_fixture_sets_and_feature_coverage(self) -> None:
        lifecycles_seen: set[str] = set()
        access_seen: set[str] = set()
        pools_seen: set[str] = set()
        runtimes_seen: set[str] = set()
        uses_kernel_seen: set[bool] = set()
        delivery_present_seen: set[bool] = set()
        offer_output_class_seen: set[bool] = set()
        declass_present_seen: set[bool] = set()
        identity_modes_seen: set[str] = set()
        host_egress_modes_seen: set[str] = set()
        rewrite_hosts_seen: set[bool] = set()

        for set_name in ("nordwerk", "suedlicht"):
            base = FIXTURES_DIR / set_name
            inst_doc = load_yaml(base / "installation.yaml")
            errors = list(self.validators["installation.schema.json"].iter_errors(inst_doc))
            self.assertEqual(errors, [], f"{set_name}/installation.yaml failed: {errors}")

            inst = inst_doc["installation"]
            declass_present_seen.add("declassifications" in inst)
            identity_modes_seen.add("in-cluster" if "service" in inst["identity"] else "external")
            host_egress_modes_seen.add(inst["host"]["apiServerEgress"])
            for ring_pin in inst["rings"].values():
                rewrite_hosts_seen.add("rewriteHosts" in ring_pin["images"])

            tomb_doc = load_yaml(base / "tombstones.yaml")
            errors = list(self.validators["tombstones.schema.json"].iter_errors(tomb_doc))
            self.assertEqual(errors, [], f"{set_name}/tombstones.yaml failed: {errors}")

            stream_files = sorted((base / "streams").glob("*.yaml"))
            self.assertGreaterEqual(len(stream_files), 4)
            for stream_path in stream_files:
                stream_doc = load_yaml(stream_path)
                errors = list(self.validators["stream.schema.json"].iter_errors(stream_doc))
                self.assertEqual(errors, [], f"{stream_path} failed: {errors}")
                stream = stream_doc["stream"]
                self.assertEqual(stream["name"], stream_path.stem)
                lifecycles_seen.add(stream["lifecycle"])
                access_seen.add(stream["access"])
                pools_seen.add(stream["pool"])
                runtimes_seen.add(stream["runtime"])
                uses_kernel_seen.add(stream["usesKernel"])
                delivery_present_seen.add("delivery" in stream)
                for offer in stream["offers"]:
                    offer_output_class_seen.add("outputDataClass" in offer)

            for contract_kind in ("identity", "git", "delivery", "registry"):
                c_path = base / "contracts" / f"{contract_kind}.yaml"
                c_doc = load_yaml(c_path)
                schema_rel = f"contracts/{contract_kind}.schema.json"
                errors = list(self.validators[schema_rel].iter_errors(c_doc))
                self.assertEqual(errors, [], f"{c_path} failed: {errors}")

        self.assertEqual(lifecycles_seen, {"active", "draining", "sleeping", "detached"})
        self.assertEqual(access_seen, {"gitops", "admin"})
        self.assertEqual(pools_seen, {"shared", "own"})
        self.assertEqual(runtimes_seen, {"default", "sandboxed"})
        self.assertEqual(uses_kernel_seen, {True, False})
        self.assertEqual(delivery_present_seen, {True, False})
        self.assertEqual(offer_output_class_seen, {True, False})
        self.assertEqual(declass_present_seen, {True, False})
        self.assertEqual(identity_modes_seen, {"in-cluster", "external"})
        self.assertEqual(host_egress_modes_seen, {"cniEntity", "cidrs"})
        self.assertEqual(rewrite_hosts_seen, {True, False})

    def test_exact_boundary_lengths_accepted(self) -> None:
        base_stream = load_yaml(FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml")
        boundary_stream = copy.deepcopy(base_stream)
        boundary_stream["stream"]["name"] = "a" + "b" * 33 + "c"  # exactly 35 chars
        boundary_stream["stream"]["offers"][0]["service"] = "s" + "t" * 55 + "u"  # exactly 57 chars
        boundary_stream["stream"]["reaches"][0]["stream"] = "x" + "y" * 33 + "z"  # exactly 35 chars
        boundary_stream["stream"]["reaches"][0]["service"] = "p" + "q" * 55 + "r"  # exactly 57 chars
        self.assertEqual(
            list(self.validators["stream.schema.json"].iter_errors(boundary_stream)),
            [],
        )

        boundary_tombstones = {
            "schema": "workspaces/v1",
            "tombstones": ["a" + "b" * 33 + "c"],
        }
        self.assertEqual(
            list(self.validators["tombstones.schema.json"].iter_errors(boundary_tombstones)),
            [],
        )

        empty_tombstones = {"schema": "workspaces/v1", "tombstones": []}
        self.assertEqual(
            list(self.validators["tombstones.schema.json"].iter_errors(empty_tombstones)),
            [],
        )

        base_inst = load_yaml(FIXTURES_DIR / "nordwerk" / "installation.yaml")
        boundary_inst = copy.deepcopy(base_inst)
        boundary_inst["installation"]["factory"] = "f" + "a" * 28 + "z"  # exactly 30 chars
        self.assertEqual(
            list(self.validators["installation.schema.json"].iter_errors(boundary_inst)),
            [],
        )

    def test_disjoint_vocabularies_w7(self) -> None:
        nw_vocab = extract_vocabulary(FIXTURES_DIR / "nordwerk")
        sl_vocab = extract_vocabulary(FIXTURES_DIR / "suedlicht")
        self.assertGreater(len(nw_vocab), 30)
        self.assertGreater(len(sl_vocab), 30)
        overlap = nw_vocab & sl_vocab
        self.assertEqual(
            overlap,
            set(),
            f"nordwerk and suedlicht fixture vocabularies must be completely disjoint (W7): {sorted(overlap)}",
        )

    def test_all_invalid_counter_example_fixtures_rejected(self) -> None:
        inv_root = FIXTURES_DIR / "invalid"
        all_invalid = sorted(inv_root.rglob("*.yaml"))
        self.assertGreaterEqual(len(all_invalid), 60)

        checked = 0
        for path in all_invalid:
            rel = path.relative_to(inv_root)
            category = rel.parts[0]
            if category == "installation":
                schema_rel = "installation.schema.json"
            elif category == "stream":
                schema_rel = "stream.schema.json"
            elif category == "tombstones":
                schema_rel = "tombstones.schema.json"
            elif category == "contracts":
                prefix = path.name.split("-", 1)[0]
                schema_rel = f"contracts/{prefix}.schema.json"
            else:
                self.fail(f"Unexpected invalid fixture category: {rel}")

            doc = load_yaml(path)
            errors = list(self.validators[schema_rel].iter_errors(doc))
            with self.subTest(fixture=rel.as_posix(), schema=schema_rel):
                self.assertTrue(
                    errors,
                    f"Invalid fixture {rel} was unexpectedly accepted by {schema_rel}",
                )
            checked += 1

        self.assertEqual(checked, len(all_invalid))

    def test_zentrale_swap_leaves_streams_tombstones_and_schemas_untouched_w18(self) -> None:
        orig_dir = FIXTURES_DIR / "nordwerk"
        swap_dir = orig_dir / "zentrale-swap"

        orig_inst = load_yaml(orig_dir / "installation.yaml")
        swap_inst = load_yaml(swap_dir / "installation.yaml")

        self.assertEqual(list(self.validators["installation.schema.json"].iter_errors(orig_inst)), [])
        self.assertEqual(list(self.validators["installation.schema.json"].iter_errors(swap_inst)), [])

        for svc in ("identity", "git", "delivery", "registry"):
            self.assertNotEqual(
                orig_inst["installation"][svc],
                swap_inst["installation"][svc],
                f"W18 swap must replace Zentrale service `{svc}`",
            )
            orig_c = load_yaml(orig_dir / "contracts" / f"{svc}.yaml")
            swap_c = load_yaml(swap_dir / "contracts" / f"{svc}.yaml")
            schema_rel = f"contracts/{svc}.schema.json"
            self.assertEqual(list(self.validators[schema_rel].iter_errors(orig_c)), [])
            self.assertEqual(list(self.validators[schema_rel].iter_errors(swap_c)), [])
            self.assertNotEqual(orig_c["provider"], swap_c["provider"])

        for unchanged_key in (
            "name",
            "factory",
            "core",
            "sizes",
            "pools",
            "runtimes",
            "dataClasses",
            "hostedModelClearance",
            "declassifications",
            "labelPrefix",
        ):
            self.assertEqual(
                orig_inst["installation"][unchanged_key],
                swap_inst["installation"][unchanged_key],
            )

        tomb_doc = load_yaml(orig_dir / "tombstones.yaml")
        self.assertEqual(list(self.validators["tombstones.schema.json"].iter_errors(tomb_doc)), [])

        for stream_path in sorted((orig_dir / "streams").glob("*.yaml")):
            stream_doc = load_yaml(stream_path)
            self.assertEqual(
                list(self.validators["stream.schema.json"].iter_errors(stream_doc)),
                [],
            )
            stream = stream_doc["stream"]
            for inst_variant in (orig_inst["installation"], swap_inst["installation"]):
                self.assertIn(stream["size"], inst_variant["sizes"])
                self.assertIn(str(stream["ring"]), inst_variant["rings"])
                self.assertIn(stream["dataClass"], inst_variant["dataClasses"])

    def test_contract_wire_payload_subschemas_enforce_invariants(self) -> None:
        nw_id = load_yaml(FIXTURES_DIR / "nordwerk" / "contracts" / "identity.yaml")["samplePayloads"]
        # D19: kernel human token must reject stream-* audience.
        bad_kernel_tok = copy.deepcopy(nw_id["kernelHumanToken"])
        bad_kernel_tok["aud"] = "stream-lagerplanung"
        self.assertTrue(
            self._validate_def("contracts/identity.schema.json", "kernelHumanTokenClaims", bad_kernel_tok)
        )

        # D19: workspace human token must require stream-* audience.
        bad_ws_tok = copy.deepcopy(nw_id["workspaceHumanToken"])
        bad_ws_tok["aud"] = "nordwerk-kernel-api"
        self.assertTrue(
            self._validate_def("contracts/identity.schema.json", "workspaceHumanTokenClaims", bad_ws_tok)
        )

        # Kernel human claim must not accept human=false.
        bad_human_flag = copy.deepcopy(nw_id["kernelHumanToken"])
        bad_human_flag["human"] = False
        self.assertTrue(
            self._validate_def("contracts/identity.schema.json", "kernelHumanTokenClaims", bad_human_flag)
        )

        # Discovery must include private_key_jwt for RFC 7523 assertions.
        bad_disc = copy.deepcopy(nw_id["oidcDiscovery"])
        bad_disc["token_endpoint_auth_methods_supported"] = ["client_secret_basic"]
        self.assertTrue(
            self._validate_def("contracts/identity.schema.json", "oidcDiscoveryDocument", bad_disc)
        )

        # Git contract wire invariants (N51d / section 7.2).
        nw_git = load_yaml(FIXTURES_DIR / "nordwerk" / "contracts" / "git.yaml")["samplePayloads"]
        renamed_missing_prev = {"path": "streams/new.yaml", "status": "renamed"}
        self.assertTrue(
            self._validate_def("contracts/git.schema.json", "changedPath", renamed_missing_prev)
        )
        renamed_with_prev = {
            "path": "streams/new.yaml",
            "status": "renamed",
            "previousPath": "streams/old.yaml",
        }
        self.assertEqual(
            self._validate_def("contracts/git.schema.json", "changedPath", renamed_with_prev),
            [],
        )

        bad_sig = {
            "commitSha": "a" * 40,
            "verified": True,
            "format": "none",
            "reason": "unsigned",
        }
        self.assertTrue(
            self._validate_def("contracts/git.schema.json", "commitSignature", bad_sig)
        )

        bad_pr_hook = copy.deepcopy(nw_git["webhookEvent"])
        del bad_pr_hook["pullRequestNumber"]
        self.assertTrue(
            self._validate_def("contracts/git.schema.json", "webhookPayload", bad_pr_hook)
        )
        valid_push_hook = copy.deepcopy(bad_pr_hook)
        valid_push_hook["event"] = "push"
        self.assertEqual(
            self._validate_def("contracts/git.schema.json", "webhookPayload", valid_push_hook),
            [],
        )

        # Delivery contract wire invariants (W19, W37, U17).
        nw_del = load_yaml(FIXTURES_DIR / "nordwerk" / "contracts" / "delivery.yaml")["samplePayloads"]
        bad_reg = copy.deepcopy(nw_del["clusterRegistration"])
        bad_reg["tlsClientConfig"]["insecure"] = True
        self.assertTrue(
            self._validate_def("contracts/delivery.schema.json", "clusterRegistrationPayload", bad_reg)
        )

        bad_app = copy.deepcopy(nw_del["application"])
        bad_app["finalizers"] = ["resources-finalizer.argocd.argoproj.io"]
        self.assertTrue(
            self._validate_def("contracts/delivery.schema.json", "nonCascadingApplicationSpec", bad_app)
        )

        bad_proj = copy.deepcopy(nw_del["streamProject"])
        bad_proj["destinations"].append(
            {"server": "https://vc-other.stream-other.svc:443", "namespace": "*"}
        )
        self.assertTrue(
            self._validate_def("contracts/delivery.schema.json", "streamProjectSpec", bad_proj)
        )

        # Registry contract wire invariants (section 7.4, W26).
        nw_reg = load_yaml(FIXTURES_DIR / "nordwerk" / "contracts" / "registry.yaml")["samplePayloads"]
        bad_pull_tag = copy.deepcopy(nw_reg["pullRequest"])
        bad_pull_tag["reference"] = "latest"
        self.assertTrue(
            self._validate_def("contracts/registry.schema.json", "ociPullRequest", bad_pull_tag)
        )
        bad_pull_caller = copy.deepcopy(nw_reg["pullRequest"])
        bad_pull_caller["caller"] = "stream-workload"
        self.assertTrue(
            self._validate_def("contracts/registry.schema.json", "ociPullRequest", bad_pull_caller)
        )

    def test_planted_schema_weakening_caught(self) -> None:
        """Planted removal of `additionalProperties: false` is caught by negative fixtures and audit."""
        extra_prop_cases: dict[str, list[Path]] = {
            "installation.schema.json": [
                FIXTURES_DIR / "invalid/installation/extra-top-level-property.yaml",
                FIXTURES_DIR / "invalid/installation/extra-installation-property.yaml",
                FIXTURES_DIR / "invalid/installation/task-budget-field.yaml",
                FIXTURES_DIR / "invalid/installation/price-field-in-usage-kinds.yaml",
                FIXTURES_DIR / "invalid/installation/invalid-ring-key.yaml",
            ],
            "stream.schema.json": [
                FIXTURES_DIR / "invalid/stream/extra-top-level-property.yaml",
                FIXTURES_DIR / "invalid/stream/extra-stream-property.yaml",
                FIXTURES_DIR / "invalid/stream/stream-factory-field.yaml",
                FIXTURES_DIR / "invalid/stream/task-budget-field.yaml",
                FIXTURES_DIR / "invalid/stream/price-field.yaml",
            ],
            "tombstones.schema.json": [
                FIXTURES_DIR / "invalid/tombstones/extra-property.yaml",
            ],
            "contracts/identity.schema.json": [
                FIXTURES_DIR / "invalid/contracts/identity-extra-property.yaml",
                FIXTURES_DIR / "invalid/contracts/identity-private-jwk-parameter.yaml",
            ],
            "contracts/git.schema.json": [
                FIXTURES_DIR / "invalid/contracts/git-extra-property.yaml",
            ],
            "contracts/delivery.schema.json": [
                FIXTURES_DIR / "invalid/contracts/delivery-extra-property.yaml",
            ],
            "contracts/registry.schema.json": [
                FIXTURES_DIR / "invalid/contracts/registry-extra-property.yaml",
            ],
        }

        for schema_rel, fixtures in extra_prop_cases.items():
            strict_validator = self.validators[schema_rel]
            weakened_schema = strip_all_additional_properties_false(self.schemas[schema_rel])
            weak_validator = jsonschema.Draft202012Validator(weakened_schema)

            for fixture_path in fixtures:
                doc = load_yaml(fixture_path)
                with self.subTest(schema=schema_rel, fixture=fixture_path.name):
                    self.assertTrue(
                        list(strict_validator.iter_errors(doc)),
                        f"Strict {schema_rel} must reject {fixture_path.name}",
                    )
                    self.assertEqual(
                        list(weak_validator.iter_errors(doc)),
                        [],
                        f"Weakened {schema_rel} without additionalProperties: false should have leaked {fixture_path.name}",
                    )

        # Single-node planted weakening: removing additionalProperties: false from ANY object node
        # in ANY of the 7 schemas must be caught immediately by the structural guard.
        for schema_rel, schema in self.schemas.items():
            node_paths = collect_object_node_paths(schema)
            self.assertGreater(len(node_paths), 0)
            for node_path in node_paths:
                mutated = copy.deepcopy(schema)
                cur: Any = mutated
                for key in node_path:
                    cur = cur[key]
                del cur["additionalProperties"]
                missing = find_object_nodes_without_additional_properties_false(mutated)
                self.assertTrue(
                    missing,
                    f"Planted removal of additionalProperties: false at {schema_rel}:{node_path} was not detected",
                )


if __name__ == "__main__":
    unittest.main()
