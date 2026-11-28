#!/usr/bin/env python3
# Feature: WS-INST-4, WS-ENT-1, WS-ENT-2, WS8a
"""Deterministic renderer for throwaway-host W2 Argo CD Application/kernel and installation overlays.

Reads the committed throwaway templates (`kernel-values.yaml`, `installation-kernel.yaml`,
`controller-values.yaml`), validates all parameterized Factory/trust-domain/operator/adapter inputs
fail-closed against `nexus_v2` (`4e0317d5`, chart `0.2.12`) and `workspaces/v1` rules, and writes:
  1. `kernel-application.yaml`: multi-source Argo CD `Application/kernel` (Source 0 declaration repo
     `$declaration/kernel/enterprise.generated.yaml` beneath Source 1 OCI `nexus-kernel` chart
     `valuesObject`, matching `SPEC.md` §8.4 and E2E Property 6).
  2. `kernel-values-object.yaml`: exported standalone Layer-2 `valuesObject` (zero secrets; consumed
     by E2E Property 6 `checksum/input` recomputation and offline `bind` check 9).
  3. `installation-overlay.yaml`: parameterized `installation` + `controller` overlay for
     `charts/installation`.
  4. `key-list.json`: canonical CellKeyList JSON for `ws-ctrl/nexus-cell-key-list`.
  5. Optional `module-configmaps.yaml`: deterministic <= 700 KiB sharded `ConfigMap` manifests for
     compiled `wasm-core/1` modules (`modules.configMaps` mounted read-only at `/var/run/nexus/modules`).
"""

from __future__ import annotations

import argparse
import base64
import copy
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Sequence

import yaml

DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$")
FACTORY_RE = re.compile(r"^[a-z0-9](?:[-a-z0-9]{0,28}[a-z0-9])?$")
ADAPTER_NAME_RE = re.compile(r"^[a-z](?:[-a-z0-9]{0,43}[a-z0-9])?$")
DNS_SUBDOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?)*$"
)
QUALIFIED_DNS_RE = re.compile(
    r"^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?)+$"
)
REALM_RE = re.compile(r"^[A-Za-z0-9._-]+$")
REPO_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
SPIFFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SHA256_REF_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ZERO_SHA256_REF = "sha256:" + ("0" * 64)
PLACEHOLDER_SHA256_REFS = frozenset({ZERO_SHA256_REF, "sha256:" + ("0" * 63) + "1"})
K8S_NAME_RE = re.compile(r"^[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?$")
CAPABILITY_RE = re.compile(r"^[a-z0-9](?:[-a-z0-9_.]*[a-z0-9])?$")
DATA_CLASS_RE = re.compile(r"^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$")
OPERATOR_TASK_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
STATUS_CONTEXT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$")
OIDC_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,128}$")
OIDC_SCOPE_RE = re.compile(r"^[A-Za-z0-9._:/-]+(?: [A-Za-z0-9._:/-]+)*$")
PINNED_IMAGE_REF_RE = re.compile(
    r"^[a-z0-9](?:[-a-z0-9._]*[a-z0-9])?(?::[0-9]+)?(?:/[a-z0-9](?:[-a-z0-9._]*[a-z0-9])?)+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$"
)

STREAM_PATTERN_PLACEHOLDER = "{stream}"

# Call shapes matching `nexus_v2@84a131fe` `kernel/crates/kernel-node/src/config.rs:623-725`.
CELL_CALLS = frozenset({"archive", "checkpoint", "checkpoint-proof", "publish"})
FACTORY_CALLS = frozenset(
    {
        "flows",
        "holds",
        "lease-check",
        "lease-release",
        "lease-renew",
        "lease-take",
        "mode",
        "set-mode",
        "signals",
        "stream-open",
        "stream-quiesce",
        "stream-resume",
        "usage-export",
    }
)
FACTORY_TASK_CALLS = frozenset({"budget", "budgets", "usage-append"})
CAPABILITY_CALLS = frozenset(
    {
        "authorize",
        "fold",
        "fork",
        "link",
        "pause",
        "project",
        "records",
        "release-history",
        "resume",
        "unused",
        "withdraw",
    }
)
CAP_XOR_FACTORY_CALLS = frozenset({"lift", "stop"})
DECISION_OBJ_CALLS = frozenset({"decision-ask", "decision-calibrate", "decision-label"})
GATE_KINDS = frozenset({"code", "pointer", "authority", "pin"})
STREAM_ADMITTED_CALLS = frozenset(
    {
        "budget",
        "budgets",
        "flows",
        "fold",
        "lift",
        "project",
        "records",
        "replay-export",
        "signals",
        "stop",
        "stream-open",
        "stream-quiesce",
        "stream-resume",
        "usage-append",
    }
)

# D21 + W2 + W1 + D27 minimum Risk Class floors (`SPEC.md` §§4.3, 8.4, 8.5, 9.8).
REQUIRED_GATE_CLASS_FLOORS: dict[str, int] = {
    "installation.yaml": 3,
    "tombstones.yaml": 3,
    "budgets.yaml": 3,
    "enterprise/*": 3,
    "kernel/enterprise.generated.yaml": 2,
    "adapters/*/adapter.yaml": 3,
    "adapters/*/binding.json": 2,
    "adapters/*/keys.json": 2,
    "schedulers/*/scheduler.yaml": 3,
}

# Layer-1 enterprise keys that Layer-2 `valuesObject` MUST NEVER set (`SPEC.md` §8.4).
FORBIDDEN_LAYER2_TOP_KEYS = frozenset({"streams"})
FORBIDDEN_LAYER2_DECL_KEYS = frozenset(
    {
        "authority",
        "calls",
        "capabilities",
        "new_runs",
        "rule_sets",
        "rule_signatures",
        "flow",
        "four_eyes",
        "tables",
        "bindings",
        "adapters",
        "duties",
        "inbound",
        "questions",
        "views",
        "principles",
    }
)

# Built-in installation Gate rules read these facts non-nullably (`kernel-values.yaml`).
BUILTIN_NON_NULLABLE_GATE_FACTS = frozenset(
    {
        "evidenz.code.approved",
        "evidenz.befugnis.grant",
        "evidenz.befugnis.principle",
    }
)
ALLOWED_EXTRA_GATE_BUNDLE_KEYS = frozenset({"rules", "required", "names", "nullable", "classes"})
REQUIRED_GATE_RULE_FIELDS_ORDER: tuple[str, ...] = ("gilt", "meldung", "name", "regel")
REQUIRED_GATE_RULE_FIELDS = frozenset(REQUIRED_GATE_RULE_FIELDS_ORDER)
ALLOWED_GATE_FACT_TYPES = frozenset({"bool", "int", "text", "ints", "texts"})
MAX_CELL_KEY_LIST_COUNT = 64
MODULE_FILENAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*\.wasm$")
MAX_MODULE_BASENAME_LEN = 128
# 700 KiB raw binary payload -> <= ~934 KiB base64 in ConfigMap.binaryData (safely under etcd 1 MiB
# cap when applied with `kubectl apply --server-side`, which omits last-applied-configuration).
MODULE_CONFIGMAP_MAX_RAW_BYTES = 700 * 1024
WASM_MAGIC = b"\x00asm"
RFC3339_UTC_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$",
    re.ASCII,
)


def build_module_configmaps(
    modules_dir: Path,
    *,
    core_release: str = "nexus-core",
    namespace: str = "ws-core",
) -> tuple[list[str], list[dict[str, Any]]]:
    """Packages validated `*.wasm` files in `modules_dir` into deterministic <= 700 KiB ConfigMaps."""
    if not DNS_LABEL_RE.fullmatch(core_release):
        raise ValueError(f"core_release must be a valid DNS label, got {core_release!r}")
    if not DNS_LABEL_RE.fullmatch(namespace):
        raise ValueError(f"namespace must be a valid DNS label, got {namespace!r}")
    if modules_dir.is_symlink() or not modules_dir.is_dir():
        raise ValueError(f"modules_dir must be a real non-symlink directory: {modules_dir}")

    entries = sorted(modules_dir.iterdir(), key=lambda p: p.name)
    if not entries:
        raise ValueError(f"modules_dir {modules_dir} contains no .wasm module files")

    files: list[tuple[str, bytes]] = []
    digest_hasher = hashlib.sha256()
    for p in entries:
        name = p.name
        if p.is_symlink():
            raise ValueError(f"modules_dir contains symlink {name!r}; symlinks are refused")
        if not p.is_file():
            raise ValueError(f"modules_dir contains non-regular entry {name!r}; subdirectories are refused")
        if ".." in name or len(name) > MAX_MODULE_BASENAME_LEN or not MODULE_FILENAME_RE.fullmatch(name):
            raise ValueError(
                f"invalid wasm module filename {name!r}: must match ^[a-z0-9][a-z0-9._-]*\\.wasm$ (<= {MAX_MODULE_BASENAME_LEN} chars, no '..')"
            )
        data = p.read_bytes()
        if len(data) < len(WASM_MAGIC) or data[:4] != WASM_MAGIC:
            raise ValueError(f"module file {name!r} is not a valid WebAssembly binary (missing \\0asm magic)")
        if len(data) > MODULE_CONFIGMAP_MAX_RAW_BYTES:
            raise ValueError(
                f"module file {name!r} ({len(data)} bytes) exceeds single ConfigMap raw budget ({MODULE_CONFIGMAP_MAX_RAW_BYTES} bytes)"
            )
        files.append((name, data))
        digest_hasher.update(name.encode("utf-8"))
        digest_hasher.update(b"\x00")
        digest_hasher.update(hashlib.sha256(data).digest())

    short_hash = digest_hasher.hexdigest()[:12]
    buckets: list[list[tuple[str, bytes]]] = []
    cur_bucket: list[tuple[str, bytes]] = []
    cur_bytes = 0
    for name, data in files:
        if cur_bucket and (cur_bytes + len(data) > MODULE_CONFIGMAP_MAX_RAW_BYTES):
            buckets.append(cur_bucket)
            cur_bucket = []
            cur_bytes = 0
        cur_bucket.append((name, data))
        cur_bytes += len(data)
    if cur_bucket:
        buckets.append(cur_bucket)

    cm_names: list[str] = []
    manifests: list[dict[str, Any]] = []
    for idx, bucket in enumerate(buckets):
        cm_name = f"{core_release}-modules-{short_hash}-{idx:02d}"
        if len(cm_name) > 63 or not DNS_LABEL_RE.fullmatch(cm_name):
            raise ValueError(f"computed module ConfigMap name {cm_name!r} is not a valid <= 63-char DNS label")
        cm_names.append(cm_name)
        manifests.append(
            {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": cm_name,
                    "namespace": namespace,
                    "labels": {
                        "app.kubernetes.io/part-of": "throwaway-core",
                        "app.kubernetes.io/component": "wasm-modules",
                        "app.kubernetes.io/instance": core_release,
                        "app.kubernetes.io/managed-by": "throwaway-core",
                    },
                },
                "binaryData": {
                    name: base64.b64encode(data).decode("ascii") for name, data in bucket
                },
            }
        )
    return cm_names, manifests


def _json_loads_unique(raw: str) -> Any:
    """Strict JSON loader rejecting duplicate object keys (parity with `_UniqueKeySafeLoader`)."""

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r}")
            out[k] = v
        return out

    return json.loads(raw, object_pairs_hook=_no_dups)


def _parse_rfc3339_timestamp(raw: Any, label: str) -> tuple[datetime, int]:
    """Validates and parses a strict UTC RFC 3339 timestamp truncated to millisecond precision,
    matching pinned `nexus_v2` `kernel-core/src/functions.rs` `instant()`."""
    if not isinstance(raw, str):
        raise ValueError(f"{label} must be a strict UTC RFC 3339 timestamp (...Z), got {raw!r}")
    match = RFC3339_UTC_RE.fullmatch(raw)
    if not match:
        raise ValueError(f"{label} must be a strict UTC RFC 3339 timestamp (...Z), got {raw!r}")
    base_utc, frac = match.group(1), match.group(2)
    try:
        dt = datetime.fromisoformat(base_utc + "+00:00")
    except ValueError as exc:
        raise ValueError(f"{label} is not a valid calendar RFC 3339 timestamp: {raw!r}") from exc
    ms = int(frac[:3].ljust(3, "0")) if frac else 0
    return (dt, ms)


def deployment_modules_converged(dep: Mapping[str, Any], expected_cms: Sequence[str]) -> bool:
    """Returns True iff Deployment `dep` observed its latest generation and its `modules` volume
    matches `expected_cms` exactly (absent when empty; single `projected` volume whose sources are
    strictly `configMap` names matching `expected_cms` in order when non-empty)."""
    if not isinstance(dep, Mapping):
        return False
    meta = dep.get("metadata")
    status = dep.get("status")
    if not isinstance(meta, Mapping) or not isinstance(status, Mapping):
        return False
    meta_gen = meta.get("generation")
    obs_gen = status.get("observedGeneration")
    if isinstance(meta_gen, bool) or not isinstance(meta_gen, int) or meta_gen < 1:
        return False
    if isinstance(obs_gen, bool) or obs_gen != meta_gen:
        return False

    spec = dep.get("spec")
    template = spec.get("template") if isinstance(spec, Mapping) else None
    pod_spec = template.get("spec") if isinstance(template, Mapping) else None
    if not isinstance(pod_spec, Mapping):
        return False
    vols = pod_spec.get("volumes")
    if vols is None:
        vols = []
    if not isinstance(vols, list):
        return False

    module_vols = [v for v in vols if isinstance(v, Mapping) and v.get("name") == "modules"]
    expected = list(expected_cms)
    if not expected:
        return len(module_vols) == 0

    if len(module_vols) != 1:
        return False
    vol = module_vols[0]
    if set(vol.keys()) != {"name", "projected"}:
        return False
    projected = vol.get("projected")
    if not isinstance(projected, Mapping):
        return False
    sources = projected.get("sources")
    if not isinstance(sources, list):
        return False
    actual: list[str] = []
    for src in sources:
        if not isinstance(src, Mapping) or set(src.keys()) != {"configMap"}:
            return False
        cm = src.get("configMap")
        if not isinstance(cm, Mapping):
            return False
        if not set(cm.keys()) <= {"name", "optional"}:
            return False
        opt = cm.get("optional")
        if opt is not None and opt is not False:
            return False
        cm_name = cm.get("name")
        if not isinstance(cm_name, str) or not cm_name:
            return False
        actual.append(cm_name)
    return actual == expected


def _normalize_rule_release_key(item: Any, *, source_label: str) -> dict[str, Any]:
    """Validates and normalizes one `rule-release` key entry fail-closed."""
    if not isinstance(item, Mapping):
        raise ValueError(f"{source_label} must be a mapping")
    key_id = item.get("id")
    if not isinstance(key_id, str) or not key_id.strip() or key_id != key_id.strip():
        raise ValueError(f"{source_label}.id must be a trimmed non-empty string")
    if key_id.startswith("example-"):
        raise ValueError(f"{source_label}.id must not start with 'example-': {key_id!r}")
    scheme = item.get("scheme")
    if scheme != "ed25519":
        raise ValueError(f"extra key {key_id!r} scheme must be 'ed25519', got {scheme!r}")
    pub = item.get("public")
    if not isinstance(pub, str) or not HEX64_RE.fullmatch(pub):
        raise ValueError(f"extra key {key_id!r} public must be 64 lowercase hex chars")
    kinds = item.get("kinds")
    if not isinstance(kinds, list) or kinds != ["rule-release"]:
        raise ValueError(
            f"extra key {key_id!r} kinds must equal ['rule-release'] (least-privilege rule-release keys only), got {kinds!r}"
        )
    from_dt = _parse_rfc3339_timestamp(item.get("from"), f"extra key {key_id!r} from")
    entry: dict[str, Any] = {
        "from": str(item["from"]),
        "id": key_id,
        "kinds": ["rule-release"],
        "public": pub,
        "scheme": "ed25519",
    }
    if "until" in item:
        if item["until"] is None:
            raise ValueError(f"extra key {key_id!r} until must not be null (omit `until` instead)")
        until_dt = _parse_rfc3339_timestamp(item["until"], f"extra key {key_id!r} until")
        if until_dt <= from_dt:
            raise ValueError(
                f"extra key {key_id!r} until ({item['until']!r}) must be strictly later than from ({item['from']!r})"
            )
        entry["until"] = str(item["until"])
    if "revokedAfter" in item:
        if item["revokedAfter"] is None:
            raise ValueError(
                f"extra key {key_id!r} revokedAfter must not be null (omit `revokedAfter` instead)"
            )
        revoked_dt = _parse_rfc3339_timestamp(
            item["revokedAfter"], f"extra key {key_id!r} revokedAfter"
        )
        if revoked_dt < from_dt:
            raise ValueError(
                f"extra key {key_id!r} revokedAfter ({item['revokedAfter']!r}) must be at or after from ({item['from']!r})"
            )
        entry["revokedAfter"] = str(item["revokedAfter"])
    return entry


def load_extra_keys(paths: Sequence[Path]) -> list[dict[str, Any]]:
    """Loads one or more JSON/YAML `rule-release` key files (e.g. `herkunft/trust-binding.json` or
    `e2e/stage3/trust-key.json`), validating fail-closed and stripping non-CellKeyList metadata."""
    normalized: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for path in paths:
        raw = path.read_text(encoding="utf-8")
        if path.suffix.lower() == ".json":
            doc = _json_loads_unique(raw)
        else:
            doc = yaml.load(raw, Loader=_UniqueKeySafeLoader)
        if not isinstance(doc, Mapping):
            raise ValueError(f"extra keys file {path} must contain a JSON/YAML object")
        if "keys" in doc:
            raw_keys = doc["keys"]
            if not isinstance(raw_keys, list) or not raw_keys:
                raise ValueError(f"extra keys file {path} `keys` must be a non-empty list")
        else:
            raw_keys = [doc]
        for idx, item in enumerate(raw_keys):
            entry = _normalize_rule_release_key(item, source_label=f"extra keys file {path} entry [{idx}]")
            if entry["id"] in seen_ids:
                raise ValueError(f"duplicate extra key id {entry['id']!r} in {path}")
            seen_ids.add(entry["id"])
            normalized.append(entry)
    return normalized


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """Strict YAML loader that fails closed on duplicate mapping keys."""


def _construct_unique_mapping(
    loader: yaml.SafeLoader, node: yaml.nodes.MappingNode, deep: bool = False
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise ValueError(f"duplicate YAML key {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)

# Plain mapping keys accepted unambiguously by `nexus_v2` `decl` (`saphyr-parser`): ASCII
# identifier characters that are never YAML 1.1/1.2 boolean, null, or float keywords.
_SAFE_PLAIN_YAML_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
_YAML_AMBIGUOUS_KEYWORDS = frozenset(
    {"", "~", "null", "true", "false", "y", "n", "yes", "no", "on", "off", ".nan", ".inf", "+.inf", "-.inf"}
)


class _StrictYamlDumper(yaml.SafeDumper):
    """YAML 1.2 dumper unambiguous under `nexus_v2` `decl` and `saphyr-parser`:
    - Disables YAML anchors/aliases (`decl` refuses anchors/aliases).
    - Double-quotes every scalar string value so versions (`1.36.6`), digests (`22d108...`,
      `sha256:...`), hex strings, and keywords can never be misread as ambiguous scalars.
    - Leaves safe identifier mapping keys plain while double-quoting any key that could be
      ambiguous (numeric ring keys `"0"`, dotted/slashed keys, YAML keywords).
    """

    def ignore_aliases(self, data: Any) -> bool:
        return True

    def represent_mapping(
        self, tag: str, mapping: Any, flow_style: bool | None = None
    ) -> yaml.MappingNode:
        value: list[tuple[yaml.Node, yaml.Node]] = []
        node = yaml.MappingNode(tag, value, flow_style=flow_style)
        if self.alias_key is not None:
            self.represented_objects[self.alias_key] = node
        best_style = True
        items = mapping.items() if hasattr(mapping, "items") else list(mapping)
        for item_key, item_value in items:
            if isinstance(item_key, str):
                key_style = (
                    None
                    if (
                        _SAFE_PLAIN_YAML_KEY_RE.fullmatch(item_key)
                        and item_key.lower() not in _YAML_AMBIGUOUS_KEYWORDS
                    )
                    else '"'
                )
                node_key = self.represent_scalar("tag:yaml.org,2002:str", item_key, style=key_style)
            else:
                node_key = self.represent_data(item_key)
            node_value = self.represent_data(item_value)
            if not (isinstance(node_key, yaml.ScalarNode) and not node_key.style):
                best_style = False
            if not (isinstance(node_value, yaml.ScalarNode) and not node_value.style):
                best_style = False
            value.append((node_key, node_value))
        if flow_style is None:
            node.flow_style = self.default_flow_style if self.default_flow_style is not None else best_style
        return node


def _represent_quoted_str(dumper: yaml.SafeDumper, data: str) -> yaml.ScalarNode:
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style='"')


_StrictYamlDumper.add_representer(str, _represent_quoted_str)


def dump_strict_yaml(doc: Any) -> str:
    """Serializes `doc` as strict, alias-free YAML with double-quoted string values (`decl`-safe)."""
    return yaml.dump(
        doc,
        Dumper=_StrictYamlDumper,
        sort_keys=False,
        default_flow_style=False,
        allow_unicode=True,
        width=4096,
    )


def load_extra_gate_rules(path: Path) -> dict[str, Any]:
    """Loads an enterprise Gate rules overlay (JSON or YAML: `build/gate.json` or `gate/regel.json`)."""
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        doc = json.loads(raw)
    else:
        doc = yaml.load(raw, Loader=_UniqueKeySafeLoader)
    if not isinstance(doc, Mapping):
        raise ValueError(f"extra gate rules file {path} must contain a JSON/YAML object")
    # Support `build/gate.json` wrapper `{digest, rules: {rules, required, names, classes, ...}}`.
    if "digest" in doc and isinstance(doc.get("rules"), Mapping):
        extra_keys = set(doc.keys()) - {"digest", "rules"}
        if extra_keys:
            raise ValueError(f"extra gate bundle {path} has unexpected top-level keys: {sorted(extra_keys)}")
        digest = doc["digest"]
        inner = dict(doc["rules"])
        if not isinstance(digest, str) or digest != canonical_sha256(inner):
            raise ValueError(f"extra gate bundle {path} digest does not match canonical SHA-256 of its rules")
        return inner
    # Support raw `gate/regel.json` (drops test-only `cases`) or direct overlay mapping.
    out = {k: v for k, v in doc.items() if k != "cases"}
    return out


def merge_extra_gate_rules(gate_rules: dict[str, Any], extra: Mapping[str, Any]) -> None:
    """Fail-closed merge of an enterprise Gate rules overlay into `declarations.gate.rules`."""
    if not isinstance(extra, Mapping):
        raise ValueError("extra_gate_rules must be a mapping")
    unknown = set(extra.keys()) - ALLOWED_EXTRA_GATE_BUNDLE_KEYS
    if unknown:
        raise ValueError(f"extra_gate_rules has unsupported keys: {sorted(unknown)}")

    base_non_nullable = frozenset(gate_rules.get("names") or {}) | BUILTIN_NON_NULLABLE_GATE_FACTS

    # 1. Merge `rules`: list of `{name, gilt, regel, meldung}`, refusing conflicting same-name bodies.
    rules_list: list[dict[str, Any]] = gate_rules.setdefault("rules", [])
    existing_by_name: dict[str, dict[str, Any]] = {
        str(r["name"]): r for r in rules_list if isinstance(r, dict) and "name" in r
    }
    if "rules" in extra:
        extra_rules = extra["rules"]
        if not isinstance(extra_rules, list):
            raise ValueError("extra_gate_rules.rules must be a list")
        for idx, item in enumerate(extra_rules):
            if not isinstance(item, Mapping):
                raise ValueError(f"extra_gate_rules.rules[{idx}] must be a mapping")
            if set(item.keys()) != REQUIRED_GATE_RULE_FIELDS:
                raise ValueError(
                    f"extra_gate_rules.rules[{idx}] keys must equal {sorted(REQUIRED_GATE_RULE_FIELDS)}, got {sorted(item.keys())}"
                )
            norm_rule: dict[str, str] = {}
            for field in REQUIRED_GATE_RULE_FIELDS_ORDER:
                val = item[field]
                if not isinstance(val, str) or not val.strip():
                    raise ValueError(f"extra_gate_rules.rules[{idx}].{field} must be a non-empty string")
                norm_rule[field] = val
            name = norm_rule["name"]
            if len(name.encode("utf-8")) > 200:
                raise ValueError(f"extra_gate_rules.rules[{idx}].name exceeds 200 UTF-8 bytes")
            if name in existing_by_name:
                raise ValueError(
                    f"extra_gate_rules rule {name!r} already exists in installation Gate bundle"
                )
            rules_list.append(norm_rule)
            existing_by_name[name] = norm_rule

    # 2. Union `required[kind]` preserving order and built-in required rules.
    req_map: dict[str, list[str]] = gate_rules.setdefault("required", {})
    if "required" in extra:
        extra_req = extra["required"]
        if not isinstance(extra_req, Mapping):
            raise ValueError("extra_gate_rules.required must be a mapping")
        for kind, names in extra_req.items():
            if kind not in GATE_KINDS:
                raise ValueError(f"extra_gate_rules.required has unsupported gate kind {kind!r}")
            if not isinstance(names, list):
                raise ValueError(f"extra_gate_rules.required.{kind} must be a list")
            target = req_map.setdefault(kind, [])
            for rule_name in names:
                if not isinstance(rule_name, str) or not rule_name.strip():
                    raise ValueError(f"extra_gate_rules.required.{kind} contains empty/non-string rule name")
                if rule_name not in existing_by_name:
                    raise ValueError(
                        f"extra_gate_rules.required.{kind} references undeclared rule {rule_name!r}"
                    )
                if rule_name not in target:
                    target.append(rule_name)

    # 3. Merge `names` refusing unknown types and type conflicts for the same fact name.
    names_map: dict[str, str] = gate_rules.setdefault("names", {})
    if "names" in extra:
        extra_names = extra["names"]
        if not isinstance(extra_names, Mapping):
            raise ValueError("extra_gate_rules.names must be a mapping")
        for fact_name, fact_type in extra_names.items():
            if not isinstance(fact_name, str) or not fact_name.strip():
                raise ValueError(f"extra_gate_rules.names key must be a non-empty string, got {fact_name!r}")
            if not isinstance(fact_type, str) or fact_type not in ALLOWED_GATE_FACT_TYPES:
                raise ValueError(
                    f"extra_gate_rules.names[{fact_name!r}] type must be one of {sorted(ALLOWED_GATE_FACT_TYPES)}, got {fact_type!r}"
                )
            prev_type = names_map.get(fact_name)
            if prev_type is not None and prev_type != fact_type:
                raise ValueError(
                    f"extra_gate_rules.names[{fact_name!r}] type conflict: {fact_type!r} vs existing {prev_type!r}"
                )
            names_map[fact_name] = fact_type

    # 4. Optional `nullable`: non-empty strings declared in merged `names`, never weakening built-in facts.
    if "nullable" in extra:
        extra_nullable = extra["nullable"]
        if not isinstance(extra_nullable, list):
            raise ValueError("extra_gate_rules.nullable must be a list")
        if extra_nullable:
            target_null: list[str] = gate_rules.setdefault("nullable", [])
            for fact_name in extra_nullable:
                if not isinstance(fact_name, str) or not fact_name.strip():
                    raise ValueError("extra_gate_rules.nullable entries must be non-empty strings")
                if fact_name in base_non_nullable:
                    raise ValueError(
                        f"extra_gate_rules.nullable cannot mark built-in Gate fact {fact_name!r} nullable"
                    )
                if fact_name not in names_map:
                    raise ValueError(
                        f"extra_gate_rules.nullable references undeclared fact {fact_name!r}"
                    )
                if fact_name not in target_null:
                    target_null.append(fact_name)

    # 5. Optional `classes`: enforce integer 0..=3 and D21/W2/W1 minimum floors.
    if "classes" in extra:
        extra_classes = extra["classes"]
        if not isinstance(extra_classes, Mapping):
            raise ValueError("extra_gate_rules.classes must be a mapping")
        _merge_gate_classes(gate_rules.setdefault("classes", {}), extra_classes)


def _merge_gate_classes(gate_classes: dict[str, int], extra_classes: Mapping[str, Any]) -> None:
    for obj_key, cls_val in extra_classes.items():
        if not isinstance(obj_key, str) or not obj_key:
            raise ValueError(f"extra gate class key must be non-empty string, got {obj_key!r}")
        if isinstance(cls_val, bool) or not isinstance(cls_val, int) or not (0 <= cls_val <= 3):
            raise ValueError(f"extra gate class for {obj_key!r} must be integer 0..=3, got {cls_val!r}")
        floor = REQUIRED_GATE_CLASS_FLOORS.get(obj_key)
        if floor is not None and cls_val < floor:
            raise ValueError(f"gate class for {obj_key!r} ({cls_val}) violates D21/W2/W1 floor >= {floor}")
        gate_classes[obj_key] = cls_val


def canonical_json_bytes(obj: Any) -> bytes:
    """RFC 8785 compatible canonical JSON for ASCII/BMP structures (sorted keys, zero whitespace)."""
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


def canonical_sha256(obj: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


def _validate_spiffe_path(name: str, path: str) -> str:
    if not path or path.startswith("stream/") or path == "stream":
        raise ValueError(f"{name} must be a non-empty SPIFFE path outside stream/, got {path!r}")
    for seg in path.split("/"):
        if seg in {"", ".", ".."} or not SPIFFE_SEGMENT_RE.fullmatch(seg):
            raise ValueError(f"{name} contains invalid SPIFFE path segment {seg!r} in {path!r}")
    return path


def _parse_csv(raw: str) -> list[str]:
    out: list[str] = []
    for item in raw.split(","):
        tok = item.strip()
        if tok and tok not in out:
            out.append(tok)
    return out


def parse_adapters_spec(raw: str) -> list[tuple[str, int]]:
    """Parses `name:port[,name:port...]` into validated unique `(name, port)` tuples."""
    adapters: list[tuple[str, int]] = []
    seen_names: set[str] = set()
    for entry in _parse_csv(raw):
        if ":" not in entry:
            raise ValueError(f"invalid adapter entry {entry!r}: expected <name>:<port>")
        name, port_raw = entry.rsplit(":", 1)
        name = name.strip()
        if not ADAPTER_NAME_RE.fullmatch(name):
            raise ValueError(
                f"invalid adapter name {name!r}: must match RFC 1035 lowercase label (1..=45 chars, leading letter)"
            )
        if name in seen_names:
            raise ValueError(f"duplicate adapter name {name!r}")
        try:
            port = int(port_raw.strip())
        except ValueError as exc:
            raise ValueError(f"invalid adapter port in {entry!r}") from exc
        if not (1024 <= port <= 65535):
            raise ValueError(f"adapter port out of range (1024..=65535) in {entry!r}")
        seen_names.add(name)
        adapters.append((name, port))
    return adapters


def build_egress_adapter_rules(
    adapters: Sequence[tuple[str, int]],
    *,
    label_prefix: str,
    installation_name: str,
) -> list[dict[str, Any]]:
    """Builds canonical W1 `egress.adapters` NetworkPolicy rules (`SPEC.md` §8.5)."""
    rules: list[dict[str, Any]] = []
    for name, port in adapters:
        rules.append(
            {
                "to": [
                    {
                        "namespaceSelector": {
                            "matchLabels": {
                                "kubernetes.io/metadata.name": f"adapter-{name}",
                                f"{label_prefix}/installation": installation_name,
                                f"{label_prefix}/adapter": name,
                            }
                        },
                        "podSelector": {
                            "matchLabels": {
                                "app.kubernetes.io/name": "binding-adapter",
                                "app.kubernetes.io/instance": name,
                                f"{label_prefix}/adapter": name,
                            }
                        },
                    }
                ],
                "ports": [{"port": port, "protocol": "TCP"}],
            }
        )
    return rules


def validate_installation_call(
    entry: Mapping[str, Any],
    *,
    factory: str,
    trust_domain: str,
    controller_spiffe_id: str,
) -> None:
    """Validates one `installationCalls` entry against `nexus_v2@84a131fe` `config.rs` and `_input.tpl`."""
    if not isinstance(entry, Mapping):
        raise ValueError(f"installationCalls entry must be a mapping, got {type(entry).__name__}")
    subj = entry.get("subject")
    call = entry.get("call")
    cap = entry.get("capability")
    obj = entry.get("object_type")
    for field_name, val in (
        ("subject", subj),
        ("call", call),
        ("capability", cap),
        ("object_type", obj),
    ):
        if not isinstance(val, str):
            raise ValueError(f"installationCalls.{field_name} must be a string, got {val!r}")
    if not subj:
        raise ValueError("installationCalls.subject must be non-empty")
    if subj == controller_spiffe_id:
        raise ValueError(f"installationCalls must not name controller SPIFFE ID {controller_spiffe_id!r}")

    stream_pattern = f"spiffe://{trust_domain}/stream/{STREAM_PATTERN_PLACEHOLDER}"
    stream_prefix = f"spiffe://{trust_domain}/stream/"
    if STREAM_PATTERN_PLACEHOLDER in subj:
        if subj != stream_pattern:
            raise ValueError(
                f"installationCalls subject {subj!r} binds {{stream}} outside {stream_pattern!r}"
            )
        if call not in STREAM_ADMITTED_CALLS:
            raise ValueError(
                f"installationCalls subject {subj!r} cannot bind Stream for call {call!r}"
            )
    elif subj.startswith(stream_prefix) and call not in STREAM_ADMITTED_CALLS:
        raise ValueError(
            f"installationCalls subject {subj!r} cannot grant Cell/Factory call {call!r} to a Stream"
        )
    elif any(ch in subj for ch in ("{", "}", "*")):
        raise ValueError(f"installationCalls subject {subj!r} contains disallowed placeholder/wildcard")

    asks = call in FACTORY_TASK_CALLS or call in DECISION_OBJ_CALLS or call == "decision-cut"
    expected_keys = {"subject", "call", "capability", "object_type"} | ({"tasks"} if asks else set())
    if set(entry.keys()) != expected_keys:
        raise ValueError(
            f"installationCalls ({call}) keys must equal {sorted(expected_keys)}, got {sorted(entry.keys())}"
        )

    if call in CELL_CALLS:
        fits = (cap == "") and (obj == "")
    elif call in FACTORY_CALLS or call in FACTORY_TASK_CALLS:
        fits = (cap == "") and (obj == factory)
    elif call == "gate":
        fits = (cap == "") and (obj in GATE_KINDS)
    elif call in CAPABILITY_CALLS or call == "decision-cut":
        fits = (cap != "") and (obj == "")
    elif call in CAP_XOR_FACTORY_CALLS:
        fits = (bool(cap) != bool(obj)) and (not obj or obj == factory)
    elif call == "replay-export":
        fits = (cap != "") and (obj == factory)
    elif call in DECISION_OBJ_CALLS:
        fits = (cap == "") and (obj != "")
    elif call == "deliver":
        fits = (cap != "") and (obj != "")
    elif call == "inbound":
        fits = (cap == "") and (obj != "")
    else:
        raise ValueError(f"installationCalls: unsupported call {call!r}")
    if not fits:
        raise ValueError(
            f"installationCalls ({call}) has invalid capability={cap!r} / object_type={obj!r} for factory={factory!r}"
        )

    if asks:
        tasks = entry.get("tasks")
        if not isinstance(tasks, list) or not tasks:
            raise ValueError(f"installationCalls ({call}) requires a non-empty tasks list")
        streamed = call in FACTORY_TASK_CALLS
        for task in tasks:
            if not isinstance(task, str) or not task:
                raise ValueError(f"installationCalls ({call}) contains empty/non-string task {task!r}")
            rest = task.replace(STREAM_PATTERN_PLACEHOLDER, "", 1) if streamed else task
            if "{" in rest or "}" in rest:
                raise ValueError(f"installationCalls ({call}) task {task!r} has invalid placeholder")


def build_operator_installation_calls(
    *,
    operator_subject: str,
    factory: str,
    trust_domain: str,
    controller_spiffe_id: str,
    capabilities: Sequence[str] = (),
    extra_tasks: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """Builds the acceptance operator `installationCalls` list for E2E Stages 1–4 (`E2E.md` §2)."""
    tasks: list[str] = ["betrieb/{stream}"]
    for cap in capabilities:
        if not CAPABILITY_RE.fullmatch(cap):
            raise ValueError(f"invalid operator capability name: {cap!r}")
        standing = f"c-{cap}"
        if standing not in tasks:
            tasks.append(standing)
    for task in extra_tasks:
        t = task.strip()
        if not t:
            continue
        if not OPERATOR_TASK_RE.fullmatch(t):
            raise ValueError(f"invalid operator budget task: {task!r}")
        if t not in tasks:
            tasks.append(t)

    entries: list[dict[str, Any]] = [
        {"subject": operator_subject, "call": "archive", "capability": "", "object_type": ""},
        {"subject": operator_subject, "call": "checkpoint", "capability": "", "object_type": ""},
        {
            "subject": operator_subject,
            "call": "checkpoint-proof",
            "capability": "",
            "object_type": "",
        },
        {"subject": operator_subject, "call": "mode", "capability": "", "object_type": factory},
        {"subject": operator_subject, "call": "set-mode", "capability": "", "object_type": factory},
        {
            "subject": operator_subject,
            "call": "stream-open",
            "capability": "",
            "object_type": factory,
        },
        {"subject": operator_subject, "call": "flows", "capability": "", "object_type": factory},
        {"subject": operator_subject, "call": "holds", "capability": "", "object_type": factory},
        {"subject": operator_subject, "call": "signals", "capability": "", "object_type": factory},
        {
            "subject": operator_subject,
            "call": "budget",
            "capability": "",
            "object_type": factory,
            "tasks": list(tasks),
        },
        {
            "subject": operator_subject,
            "call": "budgets",
            "capability": "",
            "object_type": factory,
            "tasks": list(tasks),
        },
    ]
    for cap in capabilities:
        for read_call in ("project", "fold", "records", "release-history"):
            entries.append(
                {
                    "subject": operator_subject,
                    "call": read_call,
                    "capability": cap,
                    "object_type": "",
                }
            )

    seen: set[bytes] = set()
    for entry in entries:
        validate_installation_call(
            entry,
            factory=factory,
            trust_domain=trust_domain,
            controller_spiffe_id=controller_spiffe_id,
        )
        key = canonical_json_bytes(entry)
        if key in seen:
            raise ValueError(f"duplicate installationCalls entry: {entry!r}")
        seen.add(key)
    return entries


def build_core_artifacts(
    *,
    base_kernel_values: Mapping[str, Any],
    base_installation_doc: Mapping[str, Any],
    pub_hex: str,
    chart_digest: str,
    controller_digest: str,
    factory: str = "throwaway",
    installation_name: str = "throwaway-host",
    trust_domain: str = "throwaway.example.invalid",
    kernel_path: str = "",
    label_prefix: str = "",
    entry_domain: str = "",
    realm: str = "",
    declaration_repo: str = "",
    declaration_revision: str = "main",
    git_status_context: str = "workspace",
    core_release: str = "nexus-core",
    ns_core: str = "ws-core",
    ns_ctrl: str = "ws-ctrl",
    ns_reg: str = "registry-sys",
    ns_git: str = "git-sys",
    ns_id: str = "id-sys",
    ns_delivery: str = "argocd-sys",
    pull_proxy_nodeport: int = 30500,
    operator_subject: str = "operator",
    operator_capabilities: Sequence[str] = (),
    operator_tasks: Sequence[str] = (),
    adapters: Sequence[tuple[str, int]] = (),
    adapter_chart_digest: str = "",
    adapter_spiffe_helper_image: str = "",
    data_classes: Sequence[str] = (),
    storage_class: str = "",
    snapshot_class: str = "",
    views_key_secret: str = "",
    kernel_service_account: str = "nexus-kernel",
    kernel_oidc_client_id: str = "nexus-kernel",
    kernel_oidc_scope: str = "",
    controller_git_token_secret: str = "",
    controller_oidc_scope: str = "",
    extra_gate_rules: Mapping[str, Any] | None = None,
    extra_gate_classes: Mapping[str, int] | None = None,
    extra_keys: Sequence[Mapping[str, Any]] = (),
    module_configmaps: Sequence[str] = (),
    boundary_chart_digest: str,
    vcluster_chart_digest: str,
    vcluster_ring1_chart_digest: str,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], bytes]:
    """Builds `(application_doc, values_object, installation_overlay, canonical_key_list_bytes)`."""
    if not FACTORY_RE.fullmatch(factory):
        raise ValueError(f"factory must be a single DNS label (<= 30 chars, no '.' or '/'), got {factory!r}")
    if not DNS_LABEL_RE.fullmatch(installation_name):
        raise ValueError(f"installation_name must be a DNS label, got {installation_name!r}")
    if not DNS_SUBDOMAIN_RE.fullmatch(trust_domain) or len(trust_domain) > 253:
        raise ValueError(f"trust_domain must be a valid DNS subdomain, got {trust_domain!r}")
    eff_label_prefix = label_prefix or f"ws.{trust_domain}"
    if not QUALIFIED_DNS_RE.fullmatch(eff_label_prefix) or len(eff_label_prefix) > 253:
        raise ValueError(f"label_prefix must be a qualified DNS subdomain containing a dot, got {eff_label_prefix!r}")
    eff_entry_domain = entry_domain or f"streams.{trust_domain}"
    if not QUALIFIED_DNS_RE.fullmatch(eff_entry_domain) or len(eff_entry_domain) > 214:
        raise ValueError(
            f"entry_domain must be a qualified DNS subdomain (<= 214 chars, containing a dot), got {eff_entry_domain!r}"
        )
    eff_realm = realm or factory
    if not REALM_RE.fullmatch(eff_realm):
        raise ValueError(f"realm contains invalid characters: {eff_realm!r}")
    eff_decl_repo = declaration_repo or f"{factory}/declarations"
    repo_parts = eff_decl_repo.split("/")
    if (
        len(repo_parts) != 2
        or any(not REPO_SEGMENT_RE.fullmatch(p) or p in {".", ".."} or ".." in p for p in repo_parts)
        or repo_parts[1].endswith(".git")
    ):
        raise ValueError(
            f"declaration_repo must match <owner>/<name> without .git suffix or path traversal, got {eff_decl_repo!r}"
        )
    if not declaration_revision or any(ch.isspace() for ch in declaration_revision):
        raise ValueError(f"declaration_revision must be non-empty without whitespace, got {declaration_revision!r}")
    if not STATUS_CONTEXT_RE.fullmatch(git_status_context):
        raise ValueError(f"git_status_context contains invalid characters: {git_status_context!r}")
    if not HEX64_RE.fullmatch(pub_hex):
        raise ValueError(f"key-stand-in public key must be 64 lowercase hex chars, got {pub_hex!r}")
    for dig_label, dig_val in (
        ("chart_digest", chart_digest),
        ("controller_digest", controller_digest),
        ("boundary_chart_digest", boundary_chart_digest),
        ("vcluster_chart_digest", vcluster_chart_digest),
        ("vcluster_ring1_chart_digest", vcluster_ring1_chart_digest),
    ):
        if not SHA256_REF_RE.fullmatch(dig_val) or dig_val in PLACEHOLDER_SHA256_REFS:
            raise ValueError(
                f"{dig_label} must match a real non-placeholder sha256:<64-hex>, got {dig_val!r}"
            )
    if not (30000 <= pull_proxy_nodeport <= 32767):
        raise ValueError(f"pull_proxy_nodeport must be in 30000..=32767, got {pull_proxy_nodeport}")

    for sec_label, sec_name in (
        ("views_key_secret", views_key_secret),
        ("controller_git_token_secret", controller_git_token_secret),
    ):
        if sec_name and (len(sec_name) > 253 or not K8S_NAME_RE.fullmatch(sec_name)):
            raise ValueError(f"{sec_label} must be a valid Kubernetes Secret name, got {sec_name!r}")

    if (
        not kernel_service_account
        or len(kernel_service_account) > 253
        or not K8S_NAME_RE.fullmatch(kernel_service_account)
        or kernel_service_account == "default"
    ):
        raise ValueError(
            "kernel_service_account must be a dedicated non-default Kubernetes ServiceAccount name "
            f"for forge.oidc (U24), got {kernel_service_account!r}"
        )
    if not OIDC_CLIENT_ID_RE.fullmatch(kernel_oidc_client_id):
        raise ValueError(
            f"kernel_oidc_client_id must be 1..128 non-whitespace OIDC client chars, got {kernel_oidc_client_id!r}"
        )

    def _validate_git_oidc_scope(raw_scope: str, label: str) -> None:
        if not raw_scope:
            return
        tokens = raw_scope.split(" ")
        if (
            len(raw_scope) > 256
            or not OIDC_SCOPE_RE.fullmatch(raw_scope)
            or any(
                tok.lower().startswith(("kc-admin-api", "realm-management"))
                for tok in tokens
            )
        ):
            raise ValueError(
                f"invalid {label} {raw_scope!r}: must match ^[A-Za-z0-9._:/-]+(?: [A-Za-z0-9._:/-]+)*$ "
                "(<= 256 chars) excluding kc-admin-api and realm-management"
            )

    _validate_git_oidc_scope(kernel_oidc_scope, "kernel_oidc_scope")

    kv: dict[str, Any] = copy.deepcopy(dict(base_kernel_values))
    for bad_top in FORBIDDEN_LAYER2_TOP_KEYS:
        if bad_top in kv:
            raise ValueError(f"base kernel-values.yaml must omit Layer-1 key {bad_top!r}")
    base_decl = kv.get("declarations") or {}
    for bad_decl in FORBIDDEN_LAYER2_DECL_KEYS:
        if bad_decl in base_decl:
            raise ValueError(f"base kernel-values.yaml must omit Layer-1 key declarations.{bad_decl}")

    ctrl_path = _validate_spiffe_path("installation.controller", str(kv["installation"]["controller"]))
    eff_kern_path = kernel_path or str(kv["installation"]["kernel"])
    kern_path = _validate_spiffe_path("installation.kernel", eff_kern_path)
    if ctrl_path == kern_path:
        raise ValueError("installation.controller and installation.kernel must be distinct")
    ctrl_spiffe = f"spiffe://{trust_domain}/{ctrl_path}"
    kern_spiffe = f"spiffe://{trust_domain}/{kern_path}"

    issuer = f"https://keycloak.{ns_id}.svc.cluster.local:8443/realms/{eff_realm}"
    if (kv.get("secrets") or {}).get("forgeToken"):
        raise ValueError("base kernel-values.yaml must leave secrets.forgeToken empty (U24)")

    kv["installation"]["trustDomain"] = trust_domain
    kv["installation"]["factory"] = factory
    kv["installation"]["kernel"] = kern_path
    kv["installation"]["issuer"] = issuer

    kv["edgeKeys"]["url"] = f"{issuer}/protocol/openid-connect/certs"
    kv["edgeKeys"]["otherOrigin"] = False

    kv["forge"]["endpoint"] = f"forgejo.{ns_git}.svc.cluster.local:3000"
    kv["forge"]["name"] = f"forgejo.{ns_git}.svc.cluster.local"
    kv["forge"]["repositories"] = [eff_decl_repo]
    kv["forge"]["declarations"] = eff_decl_repo
    # Pin tokenEndpoint: "" in Layer 2 so Chart 0.2.12 always derives
    # `<installation.issuer>/protocol/openid-connect/token` on the exact issuer origin.
    kv["forge"]["oidc"] = {
        "clientId": kernel_oidc_client_id,
        "scope": kernel_oidc_scope,
        "tokenEndpoint": "",
    }

    # Defence-in-depth Layer-2 pins (`SPEC.md` §§8.4, 14.1 U24): dedicated non-default
    # ServiceAccount for projected forge.oidc JWT and static secrets.forgeToken retired.
    kv["input"] = ""
    kv["imagePullPolicy"] = "IfNotPresent"
    kv["serviceAccount"] = kernel_service_account
    kv["signer"]["region"] = ""
    kv["signer"]["serviceKey"] = ""
    kv["secrets"]["viewsKey"] = views_key_secret
    kv["secrets"]["forgeToken"] = ""

    img_digest = str(kv["image"]).split("@", 1)[1]
    kv["image"] = f"localhost:{pull_proxy_nodeport}/nexus/kernel-node@{img_digest}"

    merged_keys: list[dict[str, Any]] = [
        {
            "from": "1970-01-01T00:00:00Z",
            "id": "node-1",
            "kinds": ["gate", "checkpoint", "report"],
            "public": pub_hex,
            "scheme": "ed25519",
        }
    ]
    seen_key_ids: set[str] = {"node-1"}
    for idx, extra_k in enumerate(extra_keys):
        norm_entry = _normalize_rule_release_key(extra_k, source_label=f"extra_keys[{idx}]")
        ek_id = norm_entry["id"]
        if ek_id in seen_key_ids:
            raise ValueError(f"extra_keys collides with existing key id {ek_id!r}")
        seen_key_ids.add(ek_id)
        merged_keys.append(norm_entry)
    if len(merged_keys) > MAX_CELL_KEY_LIST_COUNT:
        raise ValueError(
            f"merged declarations.keys.list has {len(merged_keys)} entries, exceeding max {MAX_CELL_KEY_LIST_COUNT}"
        )
    key_list = {"keys": merged_keys}
    key_list_canon = canonical_json_bytes(key_list)
    kv["declarations"]["keys"] = {
        "digest": "sha256:" + hashlib.sha256(key_list_canon).hexdigest(),
        "list": key_list,
    }

    gate_rules = kv["declarations"]["gate"]["rules"]
    if extra_gate_rules:
        merge_extra_gate_rules(gate_rules, extra_gate_rules)
    gate_classes = gate_rules.setdefault("classes", {})
    if extra_gate_classes:
        _merge_gate_classes(gate_classes, extra_gate_classes)
    for req_key, floor in REQUIRED_GATE_CLASS_FLOORS.items():
        if gate_classes.get(req_key, -1) < floor:
            raise ValueError(f"declarations.gate.rules.classes[{req_key!r}] must be >= {floor}")
    kv["declarations"]["gate"]["digest"] = canonical_sha256(gate_rules)

    kv["installationCalls"] = build_operator_installation_calls(
        operator_subject=operator_subject,
        factory=factory,
        trust_domain=trust_domain,
        controller_spiffe_id=ctrl_spiffe,
        capabilities=operator_capabilities,
        extra_tasks=operator_tasks,
    )

    kv["callers"] = [
        {
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": ns_ctrl}},
            "podSelector": {"matchLabels": {"app.kubernetes.io/name": "workspace-controller"}},
        },
        {
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": ns_core}},
            "podSelector": {"matchLabels": {"gateway.networking.k8s.io/gateway-name": "model-gateway"}},
        },
        {
            "namespaceSelector": {"matchLabels": {f"{eff_label_prefix}/uses-kernel": "true"}},
            "podSelector": {
                "matchExpressions": [{"key": "vcluster.loft.sh/managed-by", "operator": "Exists"}]
            },
        },
    ]

    kv["egress"]["adapters"] = build_egress_adapter_rules(
        adapters,
        label_prefix=eff_label_prefix,
        installation_name=installation_name,
    )

    validated_module_cms: list[str] = []
    seen_module_cms: set[str] = set()
    for cm in module_configmaps:
        if not isinstance(cm, str) or not cm or len(cm) > 253 or not DNS_SUBDOMAIN_RE.fullmatch(cm):
            raise ValueError(f"invalid module ConfigMap name {cm!r}: must be a valid RFC 1123 DNS subdomain")
        if cm in seen_module_cms:
            raise ValueError(f"duplicate module ConfigMap name {cm!r}")
        seen_module_cms.add(cm)
        validated_module_cms.append(cm)
    # Layer-2 defence-in-depth pin (`nexus_v2@e91d8e06` chart `0.2.3`, #258): always written by
    # Layer 2 so Layer 1 can never supply or alter `modules.configMaps`.
    kv["modules"] = {"configMaps": validated_module_cms}

    # Multi-source Argo CD Application/kernel matching `SPEC.md` §8.4 and `nexus_iac` W2 contract.
    app_doc: dict[str, Any] = {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Application",
        "metadata": {
            "name": "kernel",
            "namespace": ns_delivery,
            "labels": {"app.kubernetes.io/part-of": "throwaway-core"},
            "finalizers": ["resources-finalizer.argocd.argoproj.io"],
        },
        "spec": {
            "project": "default",
            "sources": [
                {
                    "repoURL": f"https://forgejo.{ns_git}.svc.cluster.local:3000/{eff_decl_repo}.git",
                    "targetRevision": declaration_revision,
                    "ref": "declaration",
                },
                {
                    "repoURL": f"oci://oci-registry.{ns_reg}.svc.cluster.local:5000/charts/nexus-kernel",
                    "targetRevision": chart_digest,
                    "path": ".",
                    "helm": {
                        "releaseName": core_release,
                        "ignoreMissingValueFiles": True,
                        "valueFiles": ["$declaration/kernel/enterprise.generated.yaml"],
                        "valuesObject": copy.deepcopy(kv),
                    },
                },
            ],
            "destination": {
                "server": "https://kubernetes.default.svc",
                "namespace": ns_core,
            },
            "syncPolicy": {
                "automated": {"prune": False, "selfHeal": True},
                "syncOptions": ["ServerSideApply=true"],
                "retry": {
                    "limit": 5,
                    "backoff": {"duration": "15s", "factor": 2, "maxDuration": "3m"},
                },
            },
        },
    }

    # Build complete parameterized `installation` document (deep-copied from base so replacing
    # `labelPrefix` never leaves stale `ws.throwaway.example.invalid/*` keys in `pools.*.nodeSelector`)
    # paired with `controller` image/secret overrides for `charts/installation`.
    rendered_inst: dict[str, Any] = copy.deepcopy(dict(base_installation_doc.get("installation") or {}))
    rendered_inst["name"] = installation_name
    rendered_inst["factory"] = factory
    rendered_inst["labelPrefix"] = eff_label_prefix
    rendered_inst.setdefault("identity", {})
    rendered_inst["identity"]["issuer"] = issuer
    rendered_inst["identity"]["adminUrl"] = (
        f"https://keycloak.{ns_id}.svc.cluster.local:8443/admin/realms/{eff_realm}"
    )
    rendered_inst.setdefault("git", {})
    rendered_inst["git"]["declarationRepo"] = (
        f"https://forgejo.{ns_git}.svc.cluster.local:3000/{eff_decl_repo}.git"
    )
    rendered_inst["git"]["apiUrl"] = f"https://forgejo.{ns_git}.svc.cluster.local:3000/api/v1"
    rendered_inst["git"]["statusContext"] = git_status_context
    rendered_inst.setdefault("core", {})
    rendered_inst["core"].setdefault("kernel", {})
    rendered_inst["core"]["kernel"]["service"] = f"{ns_core}/{core_release}-node"
    rendered_inst["core"].setdefault("gateway", {})
    rendered_inst["core"]["gateway"]["identityTokenPath"] = (
        f"/realms/{eff_realm}/protocol/openid-connect/token"
    )
    rendered_inst["core"]["trustDomain"] = trust_domain
    rendered_inst["core"]["kernelSpiffeId"] = kern_spiffe
    rendered_inst["core"]["controllerSpiffeId"] = ctrl_spiffe

    if adapters:
        if (
            not SHA256_REF_RE.fullmatch(adapter_chart_digest)
            or adapter_chart_digest == ZERO_SHA256_REF
        ):
            raise ValueError(
                "adapter_chart_digest must be a real non-zero sha256:<64-hex> digest whenever adapters are declared "
                f"(got {adapter_chart_digest!r})"
            )
        reg_url = str((rendered_inst.get("registry") or {}).get("url") or "")
        reg_host = reg_url.removeprefix("oci://").rstrip("/")
        if adapter_spiffe_helper_image:
            if not PINNED_IMAGE_REF_RE.fullmatch(adapter_spiffe_helper_image) or adapter_spiffe_helper_image.endswith(
                f"@{ZERO_SHA256_REF}"
            ):
                raise ValueError(
                    f"adapter_spiffe_helper_image must be a non-zero @sha256: pinned image ref, got {adapter_spiffe_helper_image!r}"
                )
            if not adapter_spiffe_helper_image.startswith(f"{reg_host}/"):
                raise ValueError(
                    f"adapter_spiffe_helper_image {adapter_spiffe_helper_image!r} must mirror under {reg_host}/ (W31)"
                )
            eff_adapter_helper = adapter_spiffe_helper_image
        else:
            helper_ref = str((base_kernel_values.get("spire") or {}).get("helper") or "")
            helper_digest = helper_ref.split("@", 1)[1] if "@" in helper_ref else ""
            if not SHA256_REF_RE.fullmatch(helper_digest) or helper_digest == ZERO_SHA256_REF:
                raise ValueError(
                    f"base kernel-values.yaml spire.helper must carry non-zero @sha256: digest, got {helper_ref!r}"
                )
            eff_adapter_helper = f"{reg_host}/mirror/spiffe/spiffe-helper:0.12.3@{helper_digest}"
        rendered_inst["core"]["adapters"] = {
            "adapterChart": f"oci://{reg_host}/charts/adapter:0.1.0@{adapter_chart_digest}",
            "spiffeHelperImage": eff_adapter_helper,
            "podSecurityVersion": "v1.35",
            "declared": [{"name": name, "port": port} for name, port in adapters],
            "nodeSelector": {f"{eff_label_prefix}/adapter-pool": "true"},
        }

    rendered_inst.setdefault("entry", {})
    rendered_inst["entry"]["domain"] = eff_entry_domain
    rendered_inst.setdefault("pools", {})
    rendered_inst["pools"].setdefault("controlPlane", {})
    rendered_inst["pools"]["controlPlane"]["nodeSelector"] = {f"{eff_label_prefix}/cp-pool": "true"}
    rendered_inst["pools"].setdefault("shared", {})
    rendered_inst["pools"]["shared"]["nodeSelector"] = {f"{eff_label_prefix}/shared-pool": "true"}

    if data_classes:
        validated_dc: list[str] = []
        for dc in data_classes:
            if not DATA_CLASS_RE.fullmatch(dc):
                raise ValueError(f"invalid dataClass name: {dc!r}")
            if dc not in validated_dc:
                validated_dc.append(dc)
        clearance = str(rendered_inst.get("hostedModelClearance", "normal"))
        if clearance not in validated_dc:
            raise ValueError(
                f"hostedModelClearance {clearance!r} must be present in dataClasses {validated_dc!r}"
            )
        rendered_inst["dataClasses"] = validated_dc

    if storage_class:
        if not K8S_NAME_RE.fullmatch(storage_class):
            raise ValueError(f"invalid storageClassName: {storage_class!r}")
        rendered_inst.setdefault("storage", {})["controlPlaneClass"] = storage_class
    if snapshot_class:
        if not K8S_NAME_RE.fullmatch(snapshot_class):
            raise ValueError(f"invalid volumeSnapshotClassName: {snapshot_class!r}")
        rendered_inst.setdefault("storage", {})["volumeSnapshotClass"] = snapshot_class

    host_cfg = rendered_inst.get("host") or {}
    if host_cfg.get("cniPolicyKind") != "CiliumNetworkPolicy" or host_cfg.get("apiServerEgress") != "cniEntity":
        raise ValueError(
            "throwaway installation must require Cilium CNI "
            "(host.cniPolicyKind=CiliumNetworkPolicy, host.apiServerEgress=cniEntity; #123)"
        )

    # Pin Stream charts in rings 0 and 1 to the real OCI manifest digests pushed into oci-registry (#123).
    rings_cfg = rendered_inst.get("rings")
    if not isinstance(rings_cfg, Mapping) or "0" not in rings_cfg or "1" not in rings_cfg:
        raise ValueError("base installation document must define rings '0' and '1'")

    def _rewrite_chart_digest(ref: str, new_digest: str, field_name: str) -> str:
        if "@sha256:" not in ref:
            raise ValueError(f"{field_name} must be an @sha256: pinned OCI chart ref, got {ref!r}")
        prefix = ref.split("@", 1)[0]
        return f"{prefix}@{new_digest}"

    rings_cfg["0"]["boundaryChart"] = _rewrite_chart_digest(
        str(rings_cfg["0"].get("boundaryChart") or ""), boundary_chart_digest, "rings.0.boundaryChart"
    )
    rings_cfg["0"]["vclusterChart"] = _rewrite_chart_digest(
        str(rings_cfg["0"].get("vclusterChart") or ""), vcluster_chart_digest, "rings.0.vclusterChart"
    )
    rings_cfg["1"]["boundaryChart"] = _rewrite_chart_digest(
        str(rings_cfg["1"].get("boundaryChart") or ""), boundary_chart_digest, "rings.1.boundaryChart"
    )
    rings_cfg["1"]["vclusterChart"] = _rewrite_chart_digest(
        str(rings_cfg["1"].get("vclusterChart") or ""), vcluster_ring1_chart_digest, "rings.1.vclusterChart"
    )

    ctrl_overlay: dict[str, Any] = {
        "image": {
            "repository": f"localhost:{pull_proxy_nodeport}/nexus/workspace-controller",
            "digest": controller_digest,
        }
    }
    if controller_git_token_secret and controller_oidc_scope:
        raise ValueError(
            "controller_git_token_secret and controller_oidc_scope are mutually exclusive (U24)"
        )
    if controller_git_token_secret:
        ctrl_overlay["gitTokenSecret"] = {"name": controller_git_token_secret, "key": "token"}
    if controller_oidc_scope:
        _validate_git_oidc_scope(controller_oidc_scope, "controller_oidc_scope")
        ctrl_overlay["oidcScope"] = controller_oidc_scope

    full_inst_overlay = {
        "schema": str(base_installation_doc.get("schema") or "workspaces/v1"),
        "installation": rendered_inst,
        "controller": ctrl_overlay,
    }
    return app_doc, kv, full_inst_overlay, key_list_canon


def main(argv: Sequence[str] | None = None) -> int:
    argv_list = list(sys.argv[1:] if argv is None else argv)
    if argv_list and argv_list[0] == "--check-deploy-modules":
        check_parser = argparse.ArgumentParser(
            description="Exit 0 iff Deployment JSON on stdin has converged to expected module ConfigMaps."
        )
        check_parser.add_argument("--check-deploy-modules", action="store_true")
        check_parser.add_argument("expected_cms", nargs="?", default="")
        check_args = check_parser.parse_args(argv_list)
        expected = [line for line in check_args.expected_cms.splitlines() if line]
        try:
            dep = json.loads(sys.stdin.read())
        except (json.JSONDecodeError, ValueError):
            return 1
        return 0 if deployment_modules_converged(dep, expected) else 1

    parser = argparse.ArgumentParser(
        description="Render throwaway-host W2 Argo CD Application/kernel and installation overlay."
    )
    parser.add_argument("--kernel-values", required=True, type=Path)
    parser.add_argument("--installation-file", required=True, type=Path)
    parser.add_argument("--signer-json", required=True)
    parser.add_argument("--chart-digest", required=True)
    parser.add_argument("--controller-digest", required=True)
    parser.add_argument("--factory", default="throwaway")
    parser.add_argument("--installation-name", default="throwaway-host")
    parser.add_argument("--trust-domain", default="throwaway.example.invalid")
    parser.add_argument("--kernel-path", default="")
    parser.add_argument("--label-prefix", default="")
    parser.add_argument("--entry-domain", default="")
    parser.add_argument("--realm", default="")
    parser.add_argument("--declaration-repo", default="")
    parser.add_argument("--declaration-revision", default="main")
    parser.add_argument("--git-status-context", default="workspace")
    parser.add_argument("--core-release", default="nexus-core")
    parser.add_argument("--ns-core", default="ws-core")
    parser.add_argument("--ns-ctrl", default="ws-ctrl")
    parser.add_argument("--ns-reg", default="registry-sys")
    parser.add_argument("--ns-git", default="git-sys")
    parser.add_argument("--ns-id", default="id-sys")
    parser.add_argument("--ns-delivery", default="argocd-sys")
    parser.add_argument("--pull-proxy-nodeport", type=int, default=30500)
    parser.add_argument("--operator-subject", default="operator")
    parser.add_argument("--operator-capabilities", default="")
    parser.add_argument("--operator-tasks", default="")
    parser.add_argument("--adapters", default="")
    parser.add_argument("--adapter-chart-digest", default="")
    parser.add_argument("--adapter-spiffe-helper-image", default="")
    parser.add_argument("--data-classes", default="")
    parser.add_argument("--storage-class", default="")
    parser.add_argument("--snapshot-class", default="")
    parser.add_argument("--views-key-secret", default="")
    parser.add_argument("--kernel-service-account", default="nexus-kernel")
    parser.add_argument("--kernel-oidc-client-id", default="nexus-kernel")
    parser.add_argument("--kernel-oidc-scope", default="")
    parser.add_argument("--controller-git-token-secret", default="")
    parser.add_argument("--controller-oidc-scope", default="")
    parser.add_argument("--extra-gate-rules-file", default="")
    parser.add_argument("--extra-gate-classes-json", default="")
    parser.add_argument("--extra-keys-file", action="append", default=[])
    parser.add_argument("--modules-dir", default="")
    parser.add_argument("--out-module-configmaps", type=Path, default=None)
    parser.add_argument("--boundary-chart-digest", required=True)
    parser.add_argument("--vcluster-chart-digest", required=True)
    parser.add_argument("--vcluster-ring1-chart-digest", required=True)
    parser.add_argument("--out-application", required=True, type=Path)
    parser.add_argument("--out-values-object", required=True, type=Path)
    parser.add_argument("--out-installation-overlay", required=True, type=Path)
    parser.add_argument("--out-key-list", required=True, type=Path)
    args = parser.parse_args(argv)

    signer_info = json.loads(args.signer_json)
    pub_hex = str(signer_info["keys"][0]["public"])
    base_kv = yaml.safe_load(args.kernel_values.read_text(encoding="utf-8"))
    base_inst = yaml.safe_load(args.installation_file.read_text(encoding="utf-8"))
    extra_gate_rules = (
        load_extra_gate_rules(Path(args.extra_gate_rules_file))
        if args.extra_gate_rules_file.strip()
        else None
    )
    extra_gate = json.loads(args.extra_gate_classes_json) if args.extra_gate_classes_json.strip() else None
    extra_key_paths: list[Path] = []
    for raw_spec in args.extra_keys_file:
        for part in _parse_csv(raw_spec):
            extra_key_paths.append(Path(part))
    extra_keys = load_extra_keys(extra_key_paths) if extra_key_paths else []

    module_cm_names: list[str] = []
    module_cm_docs: list[dict[str, Any]] = []
    if args.modules_dir.strip():
        module_cm_names, module_cm_docs = build_module_configmaps(
            Path(args.modules_dir.strip()),
            core_release=args.core_release,
            namespace=args.ns_core,
        )

    app_doc, values_obj, inst_overlay, key_list_bytes = build_core_artifacts(
        base_kernel_values=base_kv,
        base_installation_doc=base_inst,
        pub_hex=pub_hex,
        chart_digest=args.chart_digest,
        controller_digest=args.controller_digest,
        factory=args.factory,
        installation_name=args.installation_name,
        trust_domain=args.trust_domain,
        kernel_path=args.kernel_path,
        label_prefix=args.label_prefix,
        entry_domain=args.entry_domain,
        realm=args.realm,
        declaration_repo=args.declaration_repo,
        declaration_revision=args.declaration_revision,
        git_status_context=args.git_status_context,
        core_release=args.core_release,
        ns_core=args.ns_core,
        ns_ctrl=args.ns_ctrl,
        ns_reg=args.ns_reg,
        ns_git=args.ns_git,
        ns_id=args.ns_id,
        ns_delivery=args.ns_delivery,
        pull_proxy_nodeport=args.pull_proxy_nodeport,
        operator_subject=args.operator_subject,
        operator_capabilities=_parse_csv(args.operator_capabilities),
        operator_tasks=_parse_csv(args.operator_tasks),
        adapters=parse_adapters_spec(args.adapters),
        adapter_chart_digest=args.adapter_chart_digest,
        adapter_spiffe_helper_image=args.adapter_spiffe_helper_image,
        data_classes=_parse_csv(args.data_classes),
        storage_class=args.storage_class,
        snapshot_class=args.snapshot_class,
        views_key_secret=args.views_key_secret,
        kernel_service_account=args.kernel_service_account,
        kernel_oidc_client_id=args.kernel_oidc_client_id,
        kernel_oidc_scope=args.kernel_oidc_scope,
        controller_git_token_secret=args.controller_git_token_secret,
        controller_oidc_scope=args.controller_oidc_scope,
        extra_gate_rules=extra_gate_rules,
        extra_gate_classes=extra_gate,
        extra_keys=extra_keys,
        module_configmaps=module_cm_names,
        boundary_chart_digest=args.boundary_chart_digest,
        vcluster_chart_digest=args.vcluster_chart_digest,
        vcluster_ring1_chart_digest=args.vcluster_ring1_chart_digest,
    )

    args.out_application.write_text(dump_strict_yaml(app_doc), encoding="utf-8")
    args.out_values_object.write_text(dump_strict_yaml(values_obj), encoding="utf-8")
    args.out_installation_overlay.write_text(dump_strict_yaml(inst_overlay), encoding="utf-8")
    args.out_key_list.write_bytes(key_list_bytes)
    if args.out_module_configmaps is not None:
        if module_cm_docs:
            args.out_module_configmaps.write_text(
                "---\n".join(dump_strict_yaml(doc) for doc in module_cm_docs),
                encoding="utf-8",
            )
        else:
            args.out_module_configmaps.write_text("", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
