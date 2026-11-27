#!/usr/bin/env python3
# Feature: WS3a
"""Offline schema, CEL evaluation, W6/W7/W8/W12/W18/W22/W25/W28/W30/W31/W37, planted-fault,
and penetration-harness dry-run tests for charts/installation WS3a policies, PriorityClasses, and APF.
"""

from __future__ import annotations

import base64
import copy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from fractions import Fraction
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any
import unittest
from unittest import mock

import jsonschema
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "charts" / "installation"
FIXTURES_DIR = REPO_ROOT / "fixtures"
CHECK_RULES_PATH = REPO_ROOT / "tools" / "check-rules" / "check_rules.py"
PENETRATION_SCRIPT_PATH = REPO_ROOT / "harness" / "probes" / "boundary" / "admission_penetration.py"

EXPECTED_POLICY_NAMES: tuple[str, ...] = (
    "workspace-admission-a1-placement",
    "workspace-admission-a2-runtime",
    "workspace-admission-a3-priority",
    "workspace-admission-a4-services",
    "workspace-admission-a5-task-label",
    "workspace-admission-a6-namespace-guard",
    "workspace-admission-a7-grace-period",
    "workspace-admission-a8-pod-security-csi",
    "workspace-admission-delivery-secrets",
)


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


CHECK_RULES = _load_module("nexus_ws3a_check_rules", CHECK_RULES_PATH)
PENETRATION = _load_module("nexus_ws3a_penetration", PENETRATION_SCRIPT_PATH)


# ---------------------------------------------------------------------------
# Strict Kubernetes v1.35+ Draft 2020-12 JSON Schemas for WS3a resources
# ---------------------------------------------------------------------------
_OBJECT_META_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["name"],
    "properties": {
        "name": {"type": "string", "minLength": 1, "maxLength": 253},
        "labels": {"type": "object", "additionalProperties": {"type": "string"}},
        "annotations": {"type": "object", "additionalProperties": {"type": "string"}},
    },
}

_LABEL_SELECTOR_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "matchLabels": {"type": "object", "additionalProperties": {"type": "string"}},
        "matchExpressions": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["key", "operator"],
                "properties": {
                    "key": {"type": "string", "minLength": 1},
                    "operator": {"type": "string", "enum": ["In", "NotIn", "Exists", "DoesNotExist"]},
                    "values": {"type": "array", "items": {"type": "string"}},
                },
            },
        },
    },
}

_MATCH_RESOURCES_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "namespaceSelector": _LABEL_SELECTOR_SCHEMA,
        "objectSelector": _LABEL_SELECTOR_SCHEMA,
        "matchPolicy": {"type": "string", "enum": ["Exact", "Equivalent"]},
        "resourceRules": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["apiGroups", "apiVersions", "operations", "resources"],
                "properties": {
                    "apiGroups": {"type": "array", "minItems": 1, "items": {"type": "string"}},
                    "apiVersions": {"type": "array", "minItems": 1, "items": {"type": "string"}},
                    "operations": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "string",
                            "enum": ["CREATE", "UPDATE", "DELETE", "CONNECT", "*"],
                        },
                    },
                    "resources": {"type": "array", "minItems": 1, "items": {"type": "string"}},
                    "resourceNames": {"type": "array", "items": {"type": "string"}},
                    "scope": {"type": "string", "enum": ["Cluster", "Namespaced", "*"]},
                },
            },
        },
        "excludeResourceRules": {"type": "array", "items": {"type": "object"}},
    },
}

PRIORITY_CLASS_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": False,
    "required": ["apiVersion", "kind", "metadata", "value"],
    "properties": {
        "apiVersion": {"const": "scheduling.k8s.io/v1"},
        "kind": {"const": "PriorityClass"},
        "metadata": _OBJECT_META_SCHEMA,
        "value": {"type": "integer", "minimum": -2147483648, "maximum": 1000000000},
        "globalDefault": {"type": "boolean"},
        "preemptionPolicy": {"type": "string", "enum": ["PreemptLowerPriority", "Never"]},
        "description": {"type": "string", "minLength": 1},
    },
}

PRIORITY_LEVEL_CONFIG_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": False,
    "required": ["apiVersion", "kind", "metadata", "spec"],
    "properties": {
        "apiVersion": {"const": "flowcontrol.apiserver.k8s.io/v1"},
        "kind": {"const": "PriorityLevelConfiguration"},
        "metadata": _OBJECT_META_SCHEMA,
        "spec": {
            "type": "object",
            "additionalProperties": False,
            "required": ["type", "limited"],
            "properties": {
                "type": {"const": "Limited"},
                "limited": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["nominalConcurrencyShares", "limitResponse"],
                    "properties": {
                        "nominalConcurrencyShares": {"type": "integer", "minimum": 0},
                        "borrowingLimitPercent": {"type": "integer", "minimum": 0},
                        "lendablePercent": {"type": "integer", "minimum": 0, "maximum": 100},
                        "limitResponse": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["type", "queuing"],
                            "properties": {
                                "type": {"const": "Queue"},
                                "queuing": {
                                    "type": "object",
                                    "additionalProperties": False,
                                    "required": ["queues", "handSize", "queueLengthLimit"],
                                    "properties": {
                                        "queues": {"type": "integer", "minimum": 1},
                                        "handSize": {"type": "integer", "minimum": 1},
                                        "queueLengthLimit": {"type": "integer", "minimum": 1},
                                    },
                                },
                            },
                        },
                    },
                },
            },
        },
    },
}

VAP_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": False,
    "required": ["apiVersion", "kind", "metadata", "spec"],
    "properties": {
        "apiVersion": {"const": "admissionregistration.k8s.io/v1"},
        "kind": {"const": "ValidatingAdmissionPolicy"},
        "metadata": _OBJECT_META_SCHEMA,
        "spec": {
            "type": "object",
            "additionalProperties": False,
            "required": ["failurePolicy", "matchConstraints", "validations"],
            "properties": {
                "failurePolicy": {"type": "string", "enum": ["Fail", "Ignore"]},
                "matchConstraints": _MATCH_RESOURCES_SCHEMA,
                "matchConditions": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["name", "expression"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1},
                            "expression": {"type": "string", "minLength": 1},
                        },
                    },
                },
                "variables": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["name", "expression"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1},
                            "expression": {"type": "string", "minLength": 1},
                        },
                    },
                },
                "validations": {
                    "type": "array",
                    "minItems": 1,
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["expression", "message"],
                        "properties": {
                            "expression": {"type": "string", "minLength": 1},
                            "message": {"type": "string", "minLength": 1, "pattern": "^[^\\r\\n]+$"},
                            "messageExpression": {"type": "string", "minLength": 1},
                            "reason": {
                                "type": "string",
                                "enum": ["Unauthorized", "Forbidden", "Invalid", "RequestEntityTooLarge"],
                            },
                        },
                    },
                },
            },
        },
    },
}

VAP_BINDING_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": False,
    "required": ["apiVersion", "kind", "metadata", "spec"],
    "properties": {
        "apiVersion": {"const": "admissionregistration.k8s.io/v1"},
        "kind": {"const": "ValidatingAdmissionPolicyBinding"},
        "metadata": _OBJECT_META_SCHEMA,
        "spec": {
            "type": "object",
            "additionalProperties": False,
            "required": ["policyName", "validationActions"],
            "properties": {
                "policyName": {"type": "string", "minLength": 1},
                "validationActions": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"type": "string", "enum": ["Deny", "Warn", "Audit"]},
                },
                "matchResources": _MATCH_RESOURCES_SCHEMA,
            },
        },
    },
}


# ---------------------------------------------------------------------------
# Deterministic offline CEL parser & evaluator for ValidatingAdmissionPolicy
# ---------------------------------------------------------------------------
class CelEvalError(Exception):
    """Raised when a CEL expression fails to parse or hits a runtime error."""


@dataclass(frozen=True)
class _Tok:
    kind: str
    value: Any
    pos: int


_CEL_TOKEN_SPEC: tuple[tuple[str, str], ...] = (
    ("WS", r"[ \t\r\n]+"),
    ("OP2", r"&&|\|\||==|!=|<=|>="),
    ("OP1", r"[!<>+*/%?:,\[\]\{\}\(\)\.]"),
    ("STR", r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''),
    ("INT", r"-?[0-9]+"),
    ("IDENT", r"[A-Za-z_][A-Za-z0-9_]*"),
)
_CEL_TOKEN_RE = re.compile("|".join(f"(?P<{name}>{pat})" for name, pat in _CEL_TOKEN_SPEC))


def _tokenize_cel(expr: str) -> list[_Tok]:
    tokens: list[_Tok] = []
    pos = 0
    n = len(expr)
    while pos < n:
        m = _CEL_TOKEN_RE.match(expr, pos)
        if m is None:
            raise CelEvalError(f"unexpected character at pos {pos}: {expr[pos : pos + 20]!r}")
        kind = m.lastgroup
        raw = m.group(0)
        if kind == "WS":
            pass
        elif kind == "STR":
            quote = raw[0]
            inner = raw[1:-1]
            # Unescape standard CEL string escapes.
            unescaped = bytes(inner, "utf-8").decode("unicode_escape") if "\\" in inner else inner
            tokens.append(_Tok("STR", unescaped, pos))
        elif kind == "INT":
            # Disambiguate binary minus vs negative literal when needed (we don't use binary minus).
            tokens.append(_Tok("INT", int(raw), pos))
        elif kind == "IDENT":
            if raw == "true":
                tokens.append(_Tok("BOOL", True, pos))
            elif raw == "false":
                tokens.append(_Tok("BOOL", False, pos))
            elif raw == "null":
                tokens.append(_Tok("NULL", None, pos))
            elif raw == "in":
                tokens.append(_Tok("IN", "in", pos))
            else:
                tokens.append(_Tok("IDENT", raw, pos))
        else:
            tokens.append(_Tok(raw, raw, pos))
        pos = m.end()
    tokens.append(_Tok("EOF", None, n))
    return tokens


class _CelParser:
    def __init__(self, tokens: list[_Tok]) -> None:
        self.tokens = tokens
        self.idx = 0

    def peek(self) -> _Tok:
        return self.tokens[self.idx]

    def eat(self, expected_kind: str | None = None) -> _Tok:
        tok = self.tokens[self.idx]
        if expected_kind is not None and tok.kind != expected_kind:
            raise CelEvalError(f"expected {expected_kind!r}, got {tok.kind!r} ({tok.value!r}) at pos {tok.pos}")
        self.idx += 1
        return tok

    def parse(self) -> tuple[Any, ...]:
        node = self.parse_ternary()
        if self.peek().kind != "EOF":
            raise CelEvalError(f"trailing token {self.peek()!r}")
        return node

    def parse_ternary(self) -> tuple[Any, ...]:
        cond = self.parse_or()
        if self.peek().kind == "?":
            self.eat("?")
            then_expr = self.parse_ternary()
            self.eat(":")
            else_expr = self.parse_ternary()
            return ("ternary", cond, then_expr, else_expr)
        return cond

    def parse_or(self) -> tuple[Any, ...]:
        node = self.parse_and()
        while self.peek().kind == "||":
            self.eat("||")
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self) -> tuple[Any, ...]:
        node = self.parse_rel()
        while self.peek().kind == "&&":
            self.eat("&&")
            node = ("and", node, self.parse_rel())
        return node

    def parse_rel(self) -> tuple[Any, ...]:
        node = self.parse_add()
        if self.peek().kind in {"==", "!=", "<", "<=", ">", ">=", "IN"}:
            op = self.eat().kind
            rhs = self.parse_add()
            return ("rel", op, node, rhs)
        return node

    def parse_add(self) -> tuple[Any, ...]:
        node = self.parse_mul()
        while self.peek().kind == "+":
            self.eat("+")
            node = ("add", node, self.parse_mul())
        return node

    def parse_mul(self) -> tuple[Any, ...]:
        node = self.parse_unary()
        while self.peek().kind in {"*", "/", "%"}:
            op = self.eat().kind
            node = ("mul", op, node, self.parse_unary())
        return node

    def parse_unary(self) -> tuple[Any, ...]:
        if self.peek().kind == "!":
            self.eat("!")
            return ("not", self.parse_unary())
        return self.parse_postfix()

    def parse_postfix(self) -> tuple[Any, ...]:
        node = self.parse_primary()
        while True:
            tk = self.peek().kind
            if tk == ".":
                self.eat(".")
                field = self.eat("IDENT").value
                if self.peek().kind == "(":
                    self.eat("(")
                    args: list[tuple[Any, ...]] = []
                    if self.peek().kind != ")":
                        args.append(self.parse_ternary())
                        while self.peek().kind == ",":
                            self.eat(",")
                            args.append(self.parse_ternary())
                    self.eat(")")
                    node = ("method", node, field, args)
                else:
                    node = ("attr", node, field)
            elif tk == "[":
                self.eat("[")
                idx_expr = self.parse_ternary()
                self.eat("]")
                node = ("index", node, idx_expr)
            else:
                break
        return node

    def parse_primary(self) -> tuple[Any, ...]:
        tok = self.peek()
        if tok.kind in {"STR", "INT", "BOOL", "NULL"}:
            self.eat()
            return ("lit", tok.value)
        if tok.kind == "IDENT":
            name = self.eat("IDENT").value
            if self.peek().kind == "(":
                self.eat("(")
                args: list[tuple[Any, ...]] = []
                if self.peek().kind != ")":
                    args.append(self.parse_ternary())
                    while self.peek().kind == ",":
                        self.eat(",")
                        args.append(self.parse_ternary())
                self.eat(")")
                return ("call", name, args)
            return ("var", name)
        if tok.kind == "(":
            self.eat("(")
            inner = self.parse_ternary()
            self.eat(")")
            return inner
        if tok.kind == "[":
            self.eat("[")
            items: list[tuple[Any, ...]] = []
            if self.peek().kind != "]":
                items.append(self.parse_ternary())
                while self.peek().kind == ",":
                    self.eat(",")
                    if self.peek().kind == "]":
                        break
                    items.append(self.parse_ternary())
            self.eat("]")
            return ("list", items)
        if tok.kind == "{":
            self.eat("{")
            pairs: list[tuple[tuple[Any, ...], tuple[Any, ...]]] = []
            if self.peek().kind != "}":
                k = self.parse_ternary()
                self.eat(":")
                v = self.parse_ternary()
                pairs.append((k, v))
                while self.peek().kind == ",":
                    self.eat(",")
                    if self.peek().kind == "}":
                        break
                    k = self.parse_ternary()
                    self.eat(":")
                    v = self.parse_ternary()
                    pairs.append((k, v))
            self.eat("}")
            return ("map", pairs)
        raise CelEvalError(f"unexpected token {tok!r}")


class _LazyVariables:
    def __init__(self, expr_map: dict[str, tuple[Any, ...]], env: dict[str, Any]) -> None:
        self._expr_map = expr_map
        self._env = env
        self._cache: dict[str, Any] = {}

    def get_var(self, name: str) -> Any:
        if name not in self._cache:
            if name not in self._expr_map:
                raise CelEvalError(f"unknown policy variable {name!r}")
            self._cache[name] = _eval_ast(self._expr_map[name], self._env)
        return self._cache[name]


_K8S_QTY_RE = re.compile(
    r"^(?P<sign>[+-]?)(?P<num>(?:[0-9]+(?:\.[0-9]*)?)|(?:\.[0-9]+))(?P<exp>[eE][+-]?[0-9]+)?(?P<suf>Ki|Mi|Gi|Ti|Pi|Ei|n|u|m|k|M|G|T|P|E)?$"
)
_K8S_QTY_MULT: dict[str, Fraction] = {
    "": Fraction(1),
    "n": Fraction(1, 10**9),
    "u": Fraction(1, 10**6),
    "m": Fraction(1, 10**3),
    "k": Fraction(10**3),
    "M": Fraction(10**6),
    "G": Fraction(10**9),
    "T": Fraction(10**12),
    "P": Fraction(10**15),
    "E": Fraction(10**18),
    "Ki": Fraction(1024),
    "Mi": Fraction(1024**2),
    "Gi": Fraction(1024**3),
    "Ti": Fraction(1024**4),
    "Pi": Fraction(1024**5),
    "Ei": Fraction(1024**6),
}


@dataclass(frozen=True)
class _CelQuantity:
    value: Fraction


def _parse_k8s_quantity(raw: Any) -> _CelQuantity | None:
    if not isinstance(raw, str):
        return None
    m = _K8S_QTY_RE.match(raw)
    if m is None:
        return None
    exp = m.group("exp") or ""
    suf = m.group("suf") or ""
    if exp and suf:
        return None
    base = Fraction(m.group("sign") + m.group("num"))
    if exp:
        power = int(exp[1:])
        base = base * (Fraction(10) ** power) if power >= 0 else base / (Fraction(10) ** (-power))
    return _CelQuantity(base * _K8S_QTY_MULT[suf])


def _eval_has(arg_ast: tuple[Any, ...], env: dict[str, Any]) -> bool:
    if arg_ast[0] != "attr":
        raise CelEvalError(f"has() requires a field selection, got {arg_ast!r}")
    parent = _eval_ast(arg_ast[1], env)
    field = arg_ast[2]
    if parent is None:
        return False
    if not isinstance(parent, dict):
        raise CelEvalError(f"has() target is not an object: {type(parent)}")
    return field in parent and parent[field] is not None


def _eval_ast(node: tuple[Any, ...], env: dict[str, Any]) -> Any:
    op = node[0]
    if op == "lit":
        return node[1]
    if op == "var":
        name = node[1]
        if name not in env:
            raise CelEvalError(f"unbound identifier {name!r}")
        return env[name]
    if op == "list":
        return [_eval_ast(item, env) for item in node[1]]
    if op == "map":
        return {_eval_ast(k, env): _eval_ast(v, env) for k, v in node[1]}
    if op == "not":
        val = _eval_ast(node[1], env)
        if not isinstance(val, bool):
            raise CelEvalError(f"! expects bool, got {val!r}")
        return not val
    if op == "and":
        lhs = _eval_ast(node[1], env)
        if not isinstance(lhs, bool):
            raise CelEvalError(f"&& expects bool lhs, got {lhs!r}")
        if not lhs:
            return False
        rhs = _eval_ast(node[2], env)
        if not isinstance(rhs, bool):
            raise CelEvalError(f"&& expects bool rhs, got {rhs!r}")
        return rhs
    if op == "or":
        lhs = _eval_ast(node[1], env)
        if not isinstance(lhs, bool):
            raise CelEvalError(f"|| expects bool lhs, got {lhs!r}")
        if lhs:
            return True
        rhs = _eval_ast(node[2], env)
        if not isinstance(rhs, bool):
            raise CelEvalError(f"|| expects bool rhs, got {rhs!r}")
        return rhs
    if op == "ternary":
        cond = _eval_ast(node[1], env)
        if not isinstance(cond, bool):
            raise CelEvalError(f"ternary cond must be bool, got {cond!r}")
        return _eval_ast(node[2], env) if cond else _eval_ast(node[3], env)
    if op == "add":
        lhs = _eval_ast(node[1], env)
        rhs = _eval_ast(node[2], env)
        return lhs + rhs
    if op == "mul":
        mul_op, lhs_ast, rhs_ast = node[1], node[2], node[3]
        lhs = _eval_ast(lhs_ast, env)
        rhs = _eval_ast(rhs_ast, env)
        if mul_op == "*":
            return lhs * rhs
        if mul_op == "/":
            return int(lhs // rhs)
        if mul_op == "%":
            return lhs % rhs
        raise CelEvalError(f"unsupported mul op {mul_op!r}")
    if op == "rel":
        rel_op, lhs_ast, rhs_ast = node[1], node[2], node[3]
        lhs = _eval_ast(lhs_ast, env)
        rhs = _eval_ast(rhs_ast, env)
        if rel_op == "==":
            return lhs == rhs
        if rel_op == "!=":
            return lhs != rhs
        if rel_op == "<":
            return lhs < rhs
        if rel_op == "<=":
            return lhs <= rhs
        if rel_op == ">":
            return lhs > rhs
        if rel_op == ">=":
            return lhs >= rhs
        if rel_op == "IN":
            if isinstance(rhs, (list, dict)):
                return lhs in rhs
            raise CelEvalError(f"`in` rhs must be list or map, got {type(rhs)}")
        raise CelEvalError(f"unsupported rel op {rel_op!r}")
    if op == "attr":
        target = _eval_ast(node[1], env)
        field = node[2]
        if isinstance(target, _LazyVariables):
            return target.get_var(field)
        if isinstance(target, dict):
            if field not in target:
                raise CelEvalError(f"no such key {field!r} in {list(target.keys())}")
            return target[field]
        raise CelEvalError(f"cannot access field {field!r} on {target!r}")
    if op == "index":
        target = _eval_ast(node[1], env)
        key = _eval_ast(node[2], env)
        if isinstance(target, dict):
            if key not in target:
                raise CelEvalError(f"missing map key {key!r}")
            return target[key]
        if isinstance(target, list):
            return target[key]
        raise CelEvalError(f"cannot index {type(target)}")
    if op == "call":
        fn_name, args = node[1], node[2]
        if fn_name == "has":
            if len(args) != 1:
                raise CelEvalError("has() takes 1 argument")
            return _eval_has(args[0], env)
        if fn_name == "size":
            if len(args) != 1:
                raise CelEvalError("size() takes 1 argument")
            return len(_eval_ast(args[0], env))
        if fn_name == "string":
            if len(args) != 1:
                raise CelEvalError("string() takes 1 argument")
            val = _eval_ast(args[0], env)
            if isinstance(val, bytes):
                return val.decode("utf-8")
            return str(val)
        if fn_name == "bytes":
            if len(args) != 1:
                raise CelEvalError("bytes() takes 1 argument")
            val = _eval_ast(args[0], env)
            if isinstance(val, bytes):
                return val
            if isinstance(val, str):
                return val.encode("utf-8")
            raise CelEvalError(f"bytes() requires str or bytes, got {type(val)}")
        if fn_name == "isQuantity":
            if len(args) != 1:
                raise CelEvalError("isQuantity() takes 1 argument")
            val = _eval_ast(args[0], env)
            return _parse_k8s_quantity(val) is not None
        if fn_name == "quantity":
            if len(args) != 1:
                raise CelEvalError("quantity() takes 1 argument")
            val = _eval_ast(args[0], env)
            parsed = _parse_k8s_quantity(val)
            if parsed is None:
                raise CelEvalError(f"invalid Kubernetes quantity {val!r}")
            return parsed
        raise CelEvalError(f"unsupported function {fn_name!r}")
    if op == "method":
        recv_ast, method, args = node[1], node[2], node[3]
        if recv_ast == ("var", "base64"):
            if len(args) != 1:
                raise CelEvalError(f"base64.{method}() takes 1 argument")
            arg = _eval_ast(args[0], env)
            if method == "encode":
                if not isinstance(arg, bytes):
                    raise CelEvalError(f"base64.encode requires bytes, got {type(arg)}")
                return base64.b64encode(arg).decode("ascii")
            if method == "decode":
                if not isinstance(arg, str):
                    raise CelEvalError(f"base64.decode requires str, got {type(arg)}")
                return base64.b64decode(arg, validate=True)
            raise CelEvalError(f"unsupported base64.{method}")
        recv = _eval_ast(recv_ast, env)
        if method in {"all", "exists"}:
            if len(args) != 2 or args[0][0] != "var":
                raise CelEvalError(f"{method}() requires (ident, expr)")
            loop_var = args[0][1]
            pred_ast = args[1]
            if isinstance(recv, dict):
                iterable = list(recv.keys())
            elif isinstance(recv, list):
                iterable = recv
            else:
                raise CelEvalError(f"{method}() target must be list or map, got {type(recv)}")
            for item in iterable:
                child_env = dict(env)
                child_env[loop_var] = item
                res = _eval_ast(pred_ast, child_env)
                if not isinstance(res, bool):
                    raise CelEvalError(f"{method}() predicate must return bool, got {res!r}")
                if method == "all" and not res:
                    return False
                if method == "exists" and res:
                    return True
            return method == "all"
        if method == "startsWith":
            prefix = _eval_ast(args[0], env)
            if not isinstance(recv, str) or not isinstance(prefix, str):
                raise CelEvalError("startsWith requires strings")
            return recv.startswith(prefix)
        if method == "endsWith":
            suffix = _eval_ast(args[0], env)
            if not isinstance(recv, str) or not isinstance(suffix, str):
                raise CelEvalError("endsWith requires strings")
            return recv.endswith(suffix)
        if method == "substring":
            if not isinstance(recv, str) or len(args) not in {1, 2}:
                raise CelEvalError("substring requires string receiver and 1-2 int args")
            start = _eval_ast(args[0], env)
            if len(args) == 1:
                return recv[start:]
            end = _eval_ast(args[1], env)
            return recv[start:end]
        if method == "matches":
            pattern = _eval_ast(args[0], env)
            if not isinstance(recv, str) or not isinstance(pattern, str):
                raise CelEvalError("matches requires strings")
            return re.search(pattern, recv) is not None
        if method in {"compareTo", "isGreaterThan", "isLessThan"}:
            if not isinstance(recv, _CelQuantity) or len(args) != 1:
                raise CelEvalError(f"{method} requires Quantity receiver and 1 Quantity arg")
            other = _eval_ast(args[0], env)
            if not isinstance(other, _CelQuantity):
                raise CelEvalError(f"{method} requires Quantity arg, got {type(other)}")
            if method == "compareTo":
                return -1 if recv.value < other.value else (1 if recv.value > other.value else 0)
            if method == "isGreaterThan":
                return recv.value > other.value
            return recv.value < other.value
        raise CelEvalError(f"unsupported method {method!r}")
    raise CelEvalError(f"unknown AST node {node!r}")


def parse_cel(expr: str) -> tuple[Any, ...]:
    return _CelParser(_tokenize_cel(expr)).parse()


def _label_selector_matches(selector: dict[str, Any] | None, labels: dict[str, str]) -> bool:
    if not selector:
        return True
    for k, v in selector.get("matchLabels", {}).items():
        if labels.get(k) != v:
            return False
    for expr in selector.get("matchExpressions", []):
        key = expr["key"]
        op = expr["operator"]
        vals = expr.get("values", [])
        if op == "Exists":
            if key not in labels:
                return False
        elif op == "DoesNotExist":
            if key in labels:
                return False
        elif op == "In":
            if labels.get(key) not in vals:
                return False
        elif op == "NotIn":
            if key in labels and labels[key] in vals:
                return False
    return True


def _policy_matches_request(
    policy: dict[str, Any],
    binding: dict[str, Any],
    *,
    resource: str,
    operation: str,
    ns_labels: dict[str, str],
) -> bool:
    mc = policy["spec"]["matchConstraints"]
    matched_rule = False
    for rule in mc.get("resourceRules", []):
        if (operation in rule["operations"] or "*" in rule["operations"]) and (
            resource in rule["resources"] or "*" in rule["resources"]
        ):
            matched_rule = True
            break
    if not matched_rule:
        return False
    if not _label_selector_matches(mc.get("namespaceSelector"), ns_labels):
        return False
    binding_mr = binding["spec"].get("matchResources", {})
    if not _label_selector_matches(binding_mr.get("namespaceSelector"), ns_labels):
        return False
    return True


def _normalize_secret_for_admission(secret: dict[str, Any] | None) -> dict[str, Any] | None:
    """Mirrors Kubernetes SecretStrategy merging `stringData` into base64-encoded `data` before VAP."""
    if secret is None:
        return None
    out = copy.deepcopy(secret)
    string_data = out.pop("stringData", None)
    if isinstance(string_data, dict):
        data = dict(out.get("data") or {})
        for k, v in string_data.items():
            data[k] = base64.b64encode(str(v).encode("utf-8")).decode("ascii")
        out["data"] = data
    return out


def evaluate_admission(
    policies: dict[str, dict[str, Any]],
    bindings: dict[str, dict[str, Any]],
    *,
    resource: str,
    operation: str,
    obj: dict[str, Any] | None = None,
    old_obj: dict[str, Any] | None = None,
    namespace_obj: dict[str, Any] | None = None,
    username: str = "system:admin",
    request_namespace: str = "",
) -> list[tuple[str, str]]:
    """Evaluates all matching rendered ValidatingAdmissionPolicies; returns list of (policy_name, message) denials."""
    if resource == "secrets":
        obj = _normalize_secret_for_admission(obj)
        old_obj = _normalize_secret_for_admission(old_obj)
    # For Namespace resources (and namespaces/status, namespaces/finalize), Kubernetes evaluates
    # namespaceSelector against the Namespace's own labels.
    if resource in {"namespaces", "namespaces/status", "namespaces/finalize"}:
        target_ns = old_obj if operation == "DELETE" else obj
        ns_labels = dict((target_ns or {}).get("metadata", {}).get("labels", {}) or {})
    else:
        ns_labels = dict((namespace_obj or {}).get("metadata", {}).get("labels", {}) or {})
        if namespace_obj and "name" in namespace_obj.get("metadata", {}):
            ns_labels.setdefault("kubernetes.io/metadata.name", namespace_obj["metadata"]["name"])

    denials: list[tuple[str, str]] = []
    req = {
        "operation": operation,
        "namespace": request_namespace or (namespace_obj or {}).get("metadata", {}).get("name", ""),
        "userInfo": {"username": username},
    }

    for binding_name, binding in sorted(bindings.items()):
        if "Deny" not in binding["spec"].get("validationActions", []):
            continue
        policy_name = binding["spec"]["policyName"]
        policy = policies[policy_name]
        if not _policy_matches_request(
            policy,
            binding,
            resource=resource,
            operation=operation,
            ns_labels=ns_labels,
        ):
            continue

        base_env: dict[str, Any] = {
            "object": obj,
            "oldObject": old_obj,
            "namespaceObject": namespace_obj,
            "request": req,
        }
        # Mirror Kubernetes apiserver (pkg/admission/plugin/webhook/matchconditions/matcher.go:85):
        # `namespaceObject` is strictly `nil` during `matchConditions` evaluation.
        match_cond_env: dict[str, Any] = {
            "object": obj,
            "oldObject": old_obj,
            "namespaceObject": None,
            "request": req,
        }
        skip = False
        for cond in policy["spec"].get("matchConditions", []):
            try:
                res = _eval_ast(parse_cel(cond["expression"]), match_cond_env)
            except CelEvalError as exc:
                if policy["spec"].get("failurePolicy", "Fail") == "Fail":
                    denials.append((policy_name, f"matchCondition error: {exc}"))
                skip = True
                break
            if res is False:
                skip = True
                break
        if skip:
            continue

        var_asts = {v["name"]: parse_cel(v["expression"]) for v in policy["spec"].get("variables", [])}
        env = dict(base_env)
        env["variables"] = _LazyVariables(var_asts, env)

        for val in policy["spec"].get("validations", []):
            try:
                ok = _eval_ast(parse_cel(val["expression"]), env)
            except CelEvalError as exc:
                if policy["spec"].get("failurePolicy", "Fail") == "Fail":
                    denials.append((policy_name, f"CEL runtime error: {exc}"))
                break
            if not ok:
                denials.append((policy_name, val.get("message", val["expression"])))
                break
    return denials


def render_chart(values_file: Path | None = None, release_name: str = "ws3a-test") -> list[dict[str, Any]]:
    cmd = [
        "helm",
        "template",
        release_name,
        str(CHART_DIR),
        "--set",
        "controller.image.digest=sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "--set",
        "controller.spire.helperImage.digest=sha256:2222222222222222222222222222222222222222222222222222222222222222",
    ]
    if values_file is not None:
        cmd.extend(["-f", str(values_file)])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"helm template failed ({proc.returncode}):\n{proc.stderr}\n{proc.stdout}")
    return [d for d in yaml.safe_load_all(proc.stdout) if d is not None]


def split_policies_and_bindings(
    docs: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    policies = {
        d["metadata"]["name"]: d
        for d in docs
        if d.get("kind") == "ValidatingAdmissionPolicy"
    }
    bindings = {
        d["metadata"]["name"]: d
        for d in docs
        if d.get("kind") == "ValidatingAdmissionPolicyBinding"
    }
    return policies, bindings


def _canonicalize_ws3a_for_w7(text: str, installation: dict[str, Any]) -> str:
    """Replaces installation-specific values with neutral tokens to prove W7 isomorphism."""
    replacements: list[tuple[str, str]] = [
        (installation["labelPrefix"], "<LABEL_PREFIX>"),
        (installation["name"], "<INSTALL_NAME>"),
        (installation["delivery"]["namespace"], "<DELIVERY_NS>"),
        (installation["controller"]["namespace"], "<CTRL_NS>"),
        (installation["controller"]["serviceAccount"], "<CTRL_SA>"),
        (json.dumps(installation["runtimes"]["sandboxed"]), '"<RT_SANDBOXED>"'),
    ]
    for idx, rt in enumerate(installation["runtimes"]["allowed"]):
        if rt != installation["runtimes"]["sandboxed"]:
            replacements.append((json.dumps(rt), f'"<RT_ALLOWED_{idx}>"'))
    for idx, (k, v) in enumerate(sorted(installation["pools"]["controlPlane"]["nodeSelector"].items())):
        replacements.append((json.dumps(k), f'"<CP_NS_KEY_{idx}>"'))
        replacements.append((json.dumps(v), f'"<CP_NS_VAL_{idx}>"'))
    for idx, (k, v) in enumerate(sorted(installation["pools"]["shared"]["nodeSelector"].items())):
        replacements.append((json.dumps(k), f'"<SH_NS_KEY_{idx}>"'))
        replacements.append((json.dumps(v), f'"<SH_NS_VAL_{idx}>"'))

    result = text
    for old, new in sorted(replacements, key=lambda kv: len(kv[0]), reverse=True):
        result = result.replace(old, new)
    return result


class InstallationPoliciesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("helm") is None:
            raise RuntimeError("helm CLI is required for charts/tests/test_installation_policies.py")
        cls.pc_validator = jsonschema.Draft202012Validator(PRIORITY_CLASS_SCHEMA)
        cls.plc_validator = jsonschema.Draft202012Validator(PRIORITY_LEVEL_CONFIG_SCHEMA)
        cls.vap_validator = jsonschema.Draft202012Validator(VAP_SCHEMA)
        cls.vapb_validator = jsonschema.Draft202012Validator(VAP_BINDING_SCHEMA)
        for schema in (
            PRIORITY_CLASS_SCHEMA,
            PRIORITY_LEVEL_CONFIG_SCHEMA,
            VAP_SCHEMA,
            VAP_BINDING_SCHEMA,
        ):
            jsonschema.Draft202012Validator.check_schema(schema)

        cls.nordwerk_path = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        cls.suedlicht_path = FIXTURES_DIR / "suedlicht" / "installation.yaml"
        cls.swap_path = FIXTURES_DIR / "nordwerk" / "zentrale-swap" / "installation.yaml"

        cls.default_doc = yaml.safe_load((CHART_DIR / "values.yaml").read_text(encoding="utf-8"))
        cls.nordwerk_doc = yaml.safe_load(cls.nordwerk_path.read_text(encoding="utf-8"))
        cls.suedlicht_doc = yaml.safe_load(cls.suedlicht_path.read_text(encoding="utf-8"))
        cls.swap_doc = yaml.safe_load(cls.swap_path.read_text(encoding="utf-8"))

        cls.default_docs = render_chart(None, release_name="pre-ci-check")
        cls.nordwerk_docs = render_chart(cls.nordwerk_path, release_name="nw-install")
        cls.suedlicht_docs = render_chart(cls.suedlicht_path, release_name="sl-install")
        cls.swap_docs = render_chart(cls.swap_path, release_name="nw-swap")

    def _stream_ns(
        self,
        inst: dict[str, Any],
        stream: str,
        *,
        pool: str = "shared",
        runtime: str = "default",
        uses_kernel: bool = True,
        extra_labels: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        prefix = inst["labelPrefix"]
        labels = {
            f"{prefix}/stream": stream,
            f"{prefix}/pool": pool,
            f"{prefix}/runtime": runtime,
            f"{prefix}/uses-kernel": "true" if uses_kernel else "false",
        }
        if extra_labels:
            labels.update(extra_labels)
        return {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": f"stream-{stream}", "labels": labels}}

    def _valid_pod(
        self,
        inst: dict[str, Any],
        stream: str,
        *,
        pool: str = "shared",
        runtime: str = "default",
        uses_kernel: bool = True,
        synced: bool = True,
        task: str | None = "c-app-task",
        runtime_class: str | None = None,
        grace: int | None = 30,
        volumes: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        prefix = inst["labelPrefix"]
        labels: dict[str, str] = {}
        if synced:
            labels["vcluster.loft.sh/managed-by"] = f"vc-{stream}"
            if task is not None:
                labels[f"{prefix}/task"] = task
            node_selector = (
                {f"{prefix}/pool": stream}
                if pool == "own"
                else dict(inst["pools"]["shared"]["nodeSelector"])
            )
            priority = "workspace-workload"
        else:
            labels[f"{prefix}/task"] = "betrieb"
            node_selector = dict(inst["pools"]["controlPlane"]["nodeSelector"])
            priority = "workspace-control-plane"

        spec: dict[str, Any] = {
            "priorityClassName": priority,
            "nodeSelector": node_selector,
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 10001,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": "app",
                    "image": "registry.example.invalid/app:1.0",
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "capabilities": {"drop": ["ALL"]},
                    },
                }
            ],
        }
        if runtime_class is not None:
            spec["runtimeClassName"] = runtime_class
        elif synced and runtime == "sandboxed":
            spec["runtimeClassName"] = inst["runtimes"]["sandboxed"]
        if grace is not None:
            spec["terminationGracePeriodSeconds"] = grace
        if volumes is not None:
            spec["volumes"] = volumes

        return {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "pod-1", "namespace": f"stream-{stream}", "labels": labels},
            "spec": spec,
        }

    # ------------------------------------------------------------------
    # 1. Schema, inventory, W6, W7, W8, W18, W28, W31 static checks
    # ------------------------------------------------------------------
    def test_schemas_inventory_and_static_invariants_across_all_fixtures(self) -> None:
        cases = (
            ("default", self.default_doc["installation"], self.default_docs),
            ("nordwerk", self.nordwerk_doc["installation"], self.nordwerk_docs),
            ("suedlicht", self.suedlicht_doc["installation"], self.suedlicht_docs),
            ("zentrale-swap", self.swap_doc["installation"], self.swap_docs),
        )
        for label, inst, docs in cases:
            with self.subTest(fixture=label):
                pcs = [d for d in docs if d.get("kind") == "PriorityClass"]
                plcs = [d for d in docs if d.get("kind") == "PriorityLevelConfiguration"]
                vaps = [d for d in docs if d.get("kind") == "ValidatingAdmissionPolicy"]
                vapbs = [d for d in docs if d.get("kind") == "ValidatingAdmissionPolicyBinding"]

                # Exact inventory & W8 (zero CRDs)
                self.assertEqual(len(pcs), 2)
                self.assertEqual(len(plcs), 1)
                self.assertEqual(len(vaps), len(EXPECTED_POLICY_NAMES))
                self.assertEqual(len(vapbs), len(EXPECTED_POLICY_NAMES))
                self.assertFalse(any(d.get("kind") == "CustomResourceDefinition" for d in docs))

                # Validate PriorityClasses
                pc_by_name = {}
                for pc in pcs:
                    self.assertEqual(list(self.pc_validator.iter_errors(pc)), [])
                    self.assertIs(pc["globalDefault"], False)
                    self.assertEqual(pc["preemptionPolicy"], "PreemptLowerPriority")
                    self.assertEqual(pc["metadata"]["labels"]["app.kubernetes.io/part-of"], "workspace-layer")
                    self.assertEqual(
                        pc["metadata"]["labels"][f"{inst['labelPrefix']}/installation"],
                        inst["name"],
                    )
                    pc_by_name[pc["metadata"]["name"]] = pc
                self.assertEqual(set(pc_by_name), {"workspace-control-plane", "workspace-workload"})
                self.assertGreater(
                    pc_by_name["workspace-control-plane"]["value"],
                    pc_by_name["workspace-workload"]["value"],
                )
                self.assertGreater(pc_by_name["workspace-workload"]["value"], 0)
                self.assertLess(pc_by_name["workspace-control-plane"]["value"], 2_000_000_000)

                # Validate APF PriorityLevelConfiguration (W28)
                plc = plcs[0]
                self.assertEqual(list(self.plc_validator.iter_errors(plc)), [])
                self.assertEqual(plc["metadata"]["name"], "workspace-syncers")
                limited = plc["spec"]["limited"]
                self.assertGreater(limited["nominalConcurrencyShares"], 0)
                self.assertEqual(limited["borrowingLimitPercent"], 0)
                queuing = limited["limitResponse"]["queuing"]
                self.assertGreater(queuing["queues"], 1)
                self.assertLess(queuing["handSize"], queuing["queues"])
                self.assertGreater(queuing["queueLengthLimit"], 0)

                # Validate VAPs & Bindings (1:1 pairing, Fail, Deny, valid parseable CEL)
                vap_names = [v["metadata"]["name"] for v in vaps]
                vapb_names = [b["metadata"]["name"] for b in vapbs]
                self.assertEqual(tuple(vap_names), EXPECTED_POLICY_NAMES)
                self.assertEqual(tuple(vapb_names), EXPECTED_POLICY_NAMES)

                for vap in vaps:
                    errs = list(self.vap_validator.iter_errors(vap))
                    self.assertEqual(errs, [], f"{vap['metadata']['name']}: {[e.message for e in errs]}")
                    self.assertEqual(vap["spec"]["failurePolicy"], "Fail")
                    # Parse every CEL expression strictly.
                    for cond in vap["spec"].get("matchConditions", []):
                        parse_cel(cond["expression"])
                    for var in vap["spec"].get("variables", []):
                        parse_cel(var["expression"])
                    for val in vap["spec"]["validations"]:
                        parse_cel(val["expression"])
                        self.assertEqual(val.get("reason"), "Forbidden")
                        self.assertNotIn("\n", val["message"])

                for vapb in vapbs:
                    errs = list(self.vapb_validator.iter_errors(vapb))
                    self.assertEqual(errs, [], f"{vapb['metadata']['name']}: {[e.message for e in errs]}")
                    self.assertEqual(vapb["spec"]["validationActions"], ["Deny"])
                    self.assertEqual(vapb["spec"]["policyName"], vapb["metadata"]["name"])

        # Schema strictness: unknown field must fail validation.
        bad_vap = copy.deepcopy([d for d in self.nordwerk_docs if d.get("kind") == "ValidatingAdmissionPolicy"][0])
        bad_vap["spec"]["unknownField"] = True
        self.assertTrue(list(self.vap_validator.iter_errors(bad_vap)))

    def test_w7_disjoint_vocabulary_isomorphism_and_zero_leaks(self) -> None:
        ws3a_kinds = {
            "PriorityClass",
            "PriorityLevelConfiguration",
            "ValidatingAdmissionPolicy",
            "ValidatingAdmissionPolicyBinding",
        }
        nw_ws3a = [d for d in self.nordwerk_docs if d.get("kind") in ws3a_kinds]
        sl_ws3a = [d for d in self.suedlicht_docs if d.get("kind") in ws3a_kinds]

        nw_text = yaml.safe_dump_all(nw_ws3a, sort_keys=True, width=10_000)
        sl_text = yaml.safe_dump_all(sl_ws3a, sort_keys=True, width=10_000)

        for forbidden in ("suedlicht", "deploy-ctrl", "reconcile-ns", "layer-agent-sa", "gvisor", "crun", "example.invalid"):
            self.assertNotIn(forbidden, nw_text)
        for forbidden in ("nordwerk", "argocd-sys", "ws-ctrl", "ws-controller-sa", "kata", "runc", "example.invalid"):
            self.assertNotIn(forbidden, sl_text)

        self.assertEqual(
            _canonicalize_ws3a_for_w7(nw_text, self.nordwerk_doc["installation"]),
            _canonicalize_ws3a_for_w7(sl_text, self.suedlicht_doc["installation"]),
        )

        # W7 static check across charts/ and harness/
        w7_findings = CHECK_RULES.check_w7_universality(REPO_ROOT)
        self.assertEqual(w7_findings, [], [f.format() for f in w7_findings])

    def test_w18_zentrale_swap_updates_delivery_guard_only(self) -> None:
        nw_p, nw_b = split_policies_and_bindings(self.nordwerk_docs)
        sw_p, sw_b = split_policies_and_bindings(self.swap_docs)
        for name in EXPECTED_POLICY_NAMES:
            if name == "workspace-admission-delivery-secrets":
                self.assertEqual(
                    nw_p[name]["spec"]["matchConstraints"]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
                    "argocd-sys",
                )
                self.assertEqual(
                    sw_p[name]["spec"]["matchConstraints"]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
                    "gitops-alt",
                )
                self.assertIn('"argocd-sys"', nw_p[name]["spec"]["matchConditions"][0]["expression"])
                self.assertIn('"gitops-alt"', sw_p[name]["spec"]["matchConditions"][0]["expression"])
                self.assertEqual(
                    sw_b[name]["spec"]["matchResources"]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
                    "gitops-alt",
                )
            else:
                self.assertEqual(nw_p[name], sw_p[name])
                self.assertEqual(nw_b[name], sw_b[name])

    def test_multikey_nodeselector_and_fail_closed_invalid_inputs(self) -> None:
        multi = copy.deepcopy(self.nordwerk_doc)
        multi["installation"]["pools"]["shared"]["nodeSelector"] = {
            "nw.example.org/pool": "shared-workloads",
            "nw.example.org/arch": "amd64",
        }
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as fh:
            yaml.safe_dump(multi, fh, sort_keys=False)
            tmp_path = Path(fh.name)
        try:
            docs = render_chart(tmp_path, release_name="multi-ns")
        finally:
            tmp_path.unlink(missing_ok=True)
        self.assertNotIn("example.invalid", yaml.safe_dump_all(docs))
        policies, bindings = split_policies_and_bindings(docs)
        ns_obj = self._stream_ns(multi["installation"], "lagerplanung", pool="shared")
        ok_pod = self._valid_pod(multi["installation"], "lagerplanung", pool="shared")
        self.assertEqual(
            evaluate_admission(policies, bindings, resource="pods", operation="CREATE", obj=ok_pod, namespace_obj=ns_obj),
            [],
        )
        # Missing second key must be refused!
        partial_pod = copy.deepcopy(ok_pod)
        del partial_pod["spec"]["nodeSelector"]["nw.example.org/arch"]
        denials = evaluate_admission(
            policies, bindings, resource="pods", operation="CREATE", obj=partial_pod, namespace_obj=ns_obj
        )
        self.assertEqual([d[0] for d in denials], ["workspace-admission-a1-placement"])

        # Fail-closed checks on malformed inputs
        bad_cases = (
            ("invalid labelPrefix", lambda d: d["installation"].update({"labelPrefix": 'bad"inject'})),
            ("empty shared nodeSelector", lambda d: d["installation"]["pools"]["shared"].update({"nodeSelector": {}})),
            ("duplicate allowed runtimes", lambda d: d["installation"]["runtimes"].update({"allowed": ["runc", "runc"]})),
            ("invalid controller SA", lambda d: d["installation"]["controller"].update({"serviceAccount": "BAD_SA"})),
        )
        for desc, mutator in bad_cases:
            with self.subTest(case=desc):
                bad = copy.deepcopy(self.nordwerk_doc)
                mutator(bad)
                with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as fh:
                    yaml.safe_dump(bad, fh, sort_keys=False)
                    bad_path = Path(fh.name)
                try:
                    with self.assertRaises(RuntimeError):
                        render_chart(bad_path, release_name="bad-render")
                finally:
                    bad_path.unlink(missing_ok=True)

    # ------------------------------------------------------------------
    # 2. Comprehensive CEL evaluation across BOTH disjoint installations
    # ------------------------------------------------------------------
    def test_cel_positive_and_bypass_matrix_for_both_disjoint_installations(self) -> None:
        fixture_sets = (
            ("nordwerk", self.nordwerk_doc["installation"], self.nordwerk_docs, "lagerplanung"),
            ("suedlicht", self.suedlicht_doc["installation"], self.suedlicht_docs, "harbor-ops"),
        )
        for env_name, inst, docs, stream in fixture_sets:
            policies, bindings = split_policies_and_bindings(docs)
            prefix = inst["labelPrefix"]
            sandboxed_rt = inst["runtimes"]["sandboxed"]
            non_sandboxed_rt = next(rt for rt in inst["runtimes"]["allowed"] if rt != sandboxed_rt)
            ctrl_user = f"system:serviceaccount:{inst['controller']['namespace']}:{inst['controller']['serviceAccount']}"

            ns_shared_def_kern = self._stream_ns(inst, stream, pool="shared", runtime="default", uses_kernel=True)
            ns_own_def_nokern = self._stream_ns(inst, stream, pool="own", runtime="default", uses_kernel=False)
            ns_own_sand_kern = self._stream_ns(inst, stream, pool="own", runtime="sandboxed", uses_kernel=True)
            ns_delivery = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": inst["delivery"]["namespace"], "labels": {}}}
            ns_other = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "unrelated-ns", "labels": {}}}

            with self.subTest(env=env_name, phase="positive-controls"):
                # Valid synced pods across all axes
                for pod, ns_obj in (
                    (self._valid_pod(inst, stream, pool="shared", runtime="default", uses_kernel=True, task="c-sync-1"), ns_shared_def_kern),
                    (self._valid_pod(inst, stream, pool="shared", runtime="default", uses_kernel=True, runtime_class=sandboxed_rt, task="t-1"), ns_shared_def_kern),
                    (self._valid_pod(inst, stream, pool="shared", runtime="default", uses_kernel=True, volumes=[
                        {"name": "spiffe", "csi": {"driver": "csi.spiffe.io", "readOnly": True}},
                        {"name": "tmp", "emptyDir": {}},
                        {"name": "cfg", "configMap": {"name": "cm1"}},
                        {"name": "sec", "secret": {"secretName": "s1"}},
                        {"name": "pvc", "persistentVolumeClaim": {"claimName": "data"}},
                        {"name": "proj", "projected": {"sources": []}},
                        {"name": "dapi", "downwardAPI": {"items": []}},
                        {"name": "eph", "ephemeral": {"volumeClaimTemplate": {}}},
                    ]), ns_shared_def_kern),
                    (self._valid_pod(inst, stream, pool="own", runtime="default", uses_kernel=False, task=None), ns_own_def_nokern),
                    (self._valid_pod(inst, stream, pool="own", runtime="default", uses_kernel=False, runtime_class=non_sandboxed_rt, task=None), ns_own_def_nokern),
                    (self._valid_pod(inst, stream, pool="own", runtime="sandboxed", uses_kernel=True, runtime_class=sandboxed_rt, task="task.9_a"), ns_own_sand_kern),
                    # Valid non-synced control-plane pods (even without restricted PSS fields, proving baseline fallback safety)
                    (self._valid_pod(inst, stream, synced=False), ns_shared_def_kern),
                    (self._valid_pod(inst, stream, synced=False), ns_own_sand_kern),
                ):
                    self.assertEqual(
                        evaluate_admission(policies, bindings, resource="pods", operation="CREATE", obj=pod, namespace_obj=ns_obj),
                        [],
                    )

                # Non-synced pod without restricted fields still admitted (control-plane baseline fallback, §5.3)
                cp_baseline = self._valid_pod(inst, stream, synced=False)
                cp_baseline["spec"]["securityContext"] = {}
                cp_baseline["spec"]["containers"][0]["securityContext"] = {}
                self.assertEqual(
                    evaluate_admission(policies, bindings, resource="pods", operation="CREATE", obj=cp_baseline, namespace_obj=ns_shared_def_kern),
                    [],
                )

                # Scheduled pod UPDATE keeping spec.nodeName unchanged is allowed
                old_sched = self._valid_pod(inst, stream)
                old_sched["spec"]["nodeName"] = "worker-node-01"
                new_sched = copy.deepcopy(old_sched)
                new_sched["metadata"]["annotations"] = {"syncer": "updated"}
                self.assertEqual(
                    evaluate_admission(
                        policies, bindings, resource="pods", operation="UPDATE",
                        obj=new_sched, old_obj=old_sched, namespace_obj=ns_shared_def_kern,
                    ),
                    [],
                )

                # Valid ClusterIP & headless Services
                for svc_spec in ({"type": "ClusterIP", "ports": [{"port": 80}]}, {"clusterIP": "None"}):
                    svc = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "s1"}, "spec": svc_spec}
                    self.assertEqual(
                        evaluate_admission(policies, bindings, resource="services", operation="CREATE", obj=svc, namespace_obj=ns_shared_def_kern),
                        [],
                    )

                # Approved Stream namespace DELETE & unrelated namespace DELETE allowed
                ns_approved = self._stream_ns(inst, stream, extra_labels={f"{prefix}/deletion-approved": "true"})
                self.assertEqual(
                    evaluate_admission(policies, bindings, resource="namespaces", operation="DELETE", old_obj=ns_approved),
                    [],
                )
                self.assertEqual(
                    evaluate_admission(policies, bindings, resource="namespaces", operation="DELETE", old_obj=ns_other),
                    [],
                )

                # Delivery Secret guard positive controls
                valid_cluster_secret = {
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {
                        "name": f"workspace-cluster-{stream}",
                        "namespace": inst["delivery"]["namespace"],
                        "labels": {"argocd.argoproj.io/secret-type": "cluster"},
                    },
                    "data": {
                        "server": base64.b64encode(
                            f"https://vc-{stream}.stream-{stream}.svc:443".encode("utf-8")
                        ).decode("ascii"),
                    },
                }
                self.assertEqual(
                    evaluate_admission(
                        policies, bindings, resource="secrets", operation="CREATE",
                        obj=valid_cluster_secret, namespace_obj=ns_delivery, username=ctrl_user,
                    ),
                    [],
                )
                self.assertEqual(
                    evaluate_admission(
                        policies, bindings, resource="secrets", operation="UPDATE",
                        obj=valid_cluster_secret, old_obj=valid_cluster_secret, namespace_obj=ns_delivery, username=ctrl_user,
                    ),
                    [],
                )
                self.assertEqual(
                    evaluate_admission(
                        policies, bindings, resource="secrets", operation="DELETE",
                        old_obj=valid_cluster_secret, namespace_obj=ns_delivery, username=ctrl_user,
                    ),
                    [],
                )
                # Non-controller SA (e.g., Argo CD itself) updating argocd-secret is unaffected
                argocd_secret = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "argocd-secret"}}
                self.assertEqual(
                    evaluate_admission(
                        policies, bindings, resource="secrets", operation="UPDATE",
                        obj=argocd_secret, old_obj=argocd_secret, namespace_obj=ns_delivery,
                        username=f"system:serviceaccount:{inst['delivery']['namespace']}:argocd-server",
                    ),
                    [],
                )

            # --- A1 bypasses ---
            with self.subTest(env=env_name, rule="A1"):
                def assert_a1_denied(pod: dict[str, Any], ns_obj: dict[str, Any], op: str = "CREATE", old_pod: dict[str, Any] | None = None) -> None:
                    denials = evaluate_admission(
                        policies, bindings, resource="pods", operation=op, obj=pod, old_obj=old_pod, namespace_obj=ns_obj
                    )
                    self.assertIn("workspace-admission-a1-placement", [d[0] for d in denials])

                p = self._valid_pod(inst, stream); p["spec"]["nodeName"] = "node-01"
                assert_a1_denied(p, ns_shared_def_kern)

                # Setting nodeName on UPDATE of unscheduled pod
                old_u = self._valid_pod(inst, stream)
                new_u = copy.deepcopy(old_u); new_u["spec"]["nodeName"] = "node-01"
                assert_a1_denied(new_u, ns_shared_def_kern, op="UPDATE", old_pod=old_u)

                # Changing nodeName on UPDATE of scheduled pod
                old_s = self._valid_pod(inst, stream); old_s["spec"]["nodeName"] = "node-01"
                new_s = copy.deepcopy(old_s); new_s["spec"]["nodeName"] = "node-02"
                assert_a1_denied(new_s, ns_shared_def_kern, op="UPDATE", old_pod=old_s)

                # Wrong nodeSelectors
                p = self._valid_pod(inst, stream); p["spec"]["nodeSelector"] = dict(inst["pools"]["controlPlane"]["nodeSelector"])
                assert_a1_denied(p, ns_shared_def_kern)
                p = self._valid_pod(inst, stream); p["spec"]["nodeSelector"] = {}
                assert_a1_denied(p, ns_shared_def_kern)
                p = self._valid_pod(inst, stream); p["spec"]["nodeSelector"][f"{prefix}/pool"] = "other-stream"
                assert_a1_denied(p, ns_shared_def_kern)
                p = self._valid_pod(inst, stream, pool="own", uses_kernel=False, task=None)
                p["spec"]["nodeSelector"] = {f"{prefix}/pool": "other-stream"}
                assert_a1_denied(p, ns_own_def_nokern)
                p = self._valid_pod(inst, stream, pool="own", uses_kernel=False, task=None)
                p["spec"]["nodeSelector"].update(inst["pools"]["controlPlane"]["nodeSelector"])
                assert_a1_denied(p, ns_own_def_nokern)
                p = self._valid_pod(inst, stream, synced=False)
                p["spec"]["nodeSelector"] = dict(inst["pools"]["shared"]["nodeSelector"])
                assert_a1_denied(p, ns_shared_def_kern)
                # Spoofed marker & stripping marker on UPDATE
                p = self._valid_pod(inst, stream); p["metadata"]["labels"]["vcluster.loft.sh/managed-by"] = "vc-other"
                assert_a1_denied(p, ns_shared_def_kern)
                old_m = self._valid_pod(inst, stream)
                new_m = copy.deepcopy(old_m); del new_m["metadata"]["labels"]["vcluster.loft.sh/managed-by"]
                assert_a1_denied(new_m, ns_shared_def_kern, op="UPDATE", old_pod=old_m)
                # Missing pool label on Stream namespace fails closed
                ns_bad_pool = copy.deepcopy(ns_shared_def_kern); del ns_bad_pool["metadata"]["labels"][f"{prefix}/pool"]
                assert_a1_denied(self._valid_pod(inst, stream), ns_bad_pool)

                # M1: Syncer ServiceAccount (vc-<stream> or vc-vc-<stream>) creating an unmarked pod posing
                # as a control-plane pod must be refused by all pod policies, while kube-system controller succeeds.
                cp_pose = self._valid_pod(inst, stream, synced=False)
                for syncer_sa in (
                    f"system:serviceaccount:stream-{stream}:vc-{stream}",
                    f"system:serviceaccount:stream-{stream}:vc-vc-{stream}",
                ):
                    denials = evaluate_admission(
                        policies, bindings, resource="pods", operation="CREATE",
                        obj=cp_pose, namespace_obj=ns_shared_def_kern, username=syncer_sa,
                    )
                    denied_names = {d[0] for d in denials}
                    self.assertTrue(
                        {
                            "workspace-admission-a1-placement",
                            "workspace-admission-a2-runtime",
                            "workspace-admission-a3-priority",
                            "workspace-admission-a5-task-label",
                            "workspace-admission-a7-grace-period",
                            "workspace-admission-a8-pod-security-csi",
                        }.issubset(denied_names),
                        f"expected all pod policies to deny unmarked syncer SA pod, got {denied_names}",
                    )
                self.assertEqual(
                    evaluate_admission(
                        policies, bindings, resource="pods", operation="CREATE",
                        obj=cp_pose, namespace_obj=ns_shared_def_kern,
                        username="system:serviceaccount:kube-system:statefulset-controller",
                    ),
                    [],
                )

            # --- A2 bypasses ---
            with self.subTest(env=env_name, rule="A2"):
                def assert_a2_denied(pod: dict[str, Any], ns_obj: dict[str, Any]) -> None:
                    denials = evaluate_admission(policies, bindings, resource="pods", operation="CREATE", obj=pod, namespace_obj=ns_obj)
                    self.assertIn("workspace-admission-a2-runtime", [d[0] for d in denials])

                assert_a2_denied(self._valid_pod(inst, stream, runtime_class="unlisted-rt"), ns_shared_def_kern)
                p_no_sb = self._valid_pod(inst, stream, pool="own", runtime="sandboxed")
                del p_no_sb["spec"]["runtimeClassName"]
                assert_a2_denied(p_no_sb, ns_own_sand_kern)
                assert_a2_denied(self._valid_pod(inst, stream, pool="own", runtime="sandboxed", runtime_class=non_sandboxed_rt), ns_own_sand_kern)
                assert_a2_denied(self._valid_pod(inst, stream, pool="own", runtime="default", uses_kernel=False, task=None, runtime_class=sandboxed_rt), ns_own_def_nokern)
                assert_a2_denied(self._valid_pod(inst, stream, synced=False, runtime_class=sandboxed_rt), ns_shared_def_kern)
                ns_bad_rt = copy.deepcopy(ns_shared_def_kern); del ns_bad_rt["metadata"]["labels"][f"{prefix}/runtime"]
                assert_a2_denied(self._valid_pod(inst, stream), ns_bad_rt)

            # --- A3 bypasses ---
            with self.subTest(env=env_name, rule="A3"):
                for pod in (
                    {**self._valid_pod(inst, stream), "spec": {**self._valid_pod(inst, stream)["spec"], "priorityClassName": "workspace-control-plane"}},
                    {**self._valid_pod(inst, stream), "spec": {**self._valid_pod(inst, stream)["spec"], "priorityClassName": "system-cluster-critical"}},
                    {**self._valid_pod(inst, stream), "spec": {k: v for k, v in self._valid_pod(inst, stream)["spec"].items() if k != "priorityClassName"}},
                    {**self._valid_pod(inst, stream, synced=False), "spec": {**self._valid_pod(inst, stream, synced=False)["spec"], "priorityClassName": "workspace-workload"}},
                ):
                    denials = evaluate_admission(policies, bindings, resource="pods", operation="CREATE", obj=pod, namespace_obj=ns_shared_def_kern)
                    self.assertIn("workspace-admission-a3-priority", [d[0] for d in denials])

            # --- A4 bypasses ---
            with self.subTest(env=env_name, rule="A4"):
                for op in ("CREATE", "UPDATE"):
                    for bad_spec in (
                        {"type": "LoadBalancer"},
                        {"type": "NodePort"},
                        {"type": "ExternalName", "externalName": "evil.example.invalid"},
                        {"type": "ClusterIP", "externalIPs": ["203.0.113.10"]},
                        {"type": "ClusterIP", "externalName": "smuggled.example.invalid"},
                    ):
                        svc = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "bad-svc"}, "spec": bad_spec}
                        denials = evaluate_admission(
                            policies, bindings, resource="services", operation=op, obj=svc, old_obj=svc if op == "UPDATE" else None, namespace_obj=ns_shared_def_kern
                        )
                        self.assertEqual([d[0] for d in denials], ["workspace-admission-a4-services"])

            # --- A5 bypasses ---
            with self.subTest(env=env_name, rule="A5"):
                for bad_task in (None, "", "betrieb", "Betrieb", "BETRIEB", "-bad", "bad-", "bad/slash", "a" * 64):
                    pod = self._valid_pod(inst, stream, task=bad_task)
                    denials = evaluate_admission(policies, bindings, resource="pods", operation="CREATE", obj=pod, namespace_obj=ns_shared_def_kern)
                    self.assertIn("workspace-admission-a5-task-label", [d[0] for d in denials], f"task={bad_task!r}")

                # UPDATE mutating task label to betrieb denied
                old_t = self._valid_pod(inst, stream, task="c-valid")
                new_t = copy.deepcopy(old_t); new_t["metadata"]["labels"][f"{prefix}/task"] = "betrieb"
                denials = evaluate_admission(policies, bindings, resource="pods", operation="UPDATE", obj=new_t, old_obj=old_t, namespace_obj=ns_shared_def_kern)
                self.assertIn("workspace-admission-a5-task-label", [d[0] for d in denials])

                # Non-synced pod without betrieb denied
                cp_no_task = self._valid_pod(inst, stream, synced=False)
                del cp_no_task["metadata"]["labels"][f"{prefix}/task"]
                denials = evaluate_admission(policies, bindings, resource="pods", operation="CREATE", obj=cp_no_task, namespace_obj=ns_shared_def_kern)
                self.assertIn("workspace-admission-a5-task-label", [d[0] for d in denials])

            # --- A6 bypasses ---
            with self.subTest(env=env_name, rule="A6"):
                for bad_ns in (
                    ns_shared_def_kern,
                    self._stream_ns(inst, stream, extra_labels={f"{prefix}/deletion-approved": "false"}),
                    self._stream_ns(inst, stream, extra_labels={f"{prefix}/deletion-approved": ""}),
                ):
                    denials = evaluate_admission(policies, bindings, resource="namespaces", operation="DELETE", old_obj=bad_ns)
                    self.assertEqual([d[0] for d in denials], ["workspace-admission-a6-namespace-guard"])

            # --- A7 bypasses ---
            with self.subTest(env=env_name, rule="A7"):
                for bad_grace in (300, 31, -1, None):
                    pod = self._valid_pod(inst, stream, grace=bad_grace)
                    denials = evaluate_admission(policies, bindings, resource="pods", operation="CREATE", obj=pod, namespace_obj=ns_shared_def_kern)
                    self.assertIn("workspace-admission-a7-grace-period", [d[0] for d in denials], f"grace={bad_grace!r}")

            # --- A8 bypasses (PSS restricted + CSI allow-list + ephemeralContainers) ---
            with self.subTest(env=env_name, rule="A8"):
                def a8_case(mutator: Any, *, resource: str = "pods", op: str = "CREATE") -> None:
                    old_p = self._valid_pod(inst, stream) if op == "UPDATE" else None
                    p = copy.deepcopy(old_p) if old_p else self._valid_pod(inst, stream)
                    mutator(p)
                    denials = evaluate_admission(
                        policies, bindings, resource=resource, operation=op, obj=p, old_obj=old_p, namespace_obj=ns_shared_def_kern
                    )
                    self.assertIn("workspace-admission-a8-pod-security-csi", [d[0] for d in denials])

                a8_case(lambda p: p["spec"]["containers"][0]["securityContext"].update({"privileged": True}))
                a8_case(lambda p: p["spec"].update({"hostNetwork": True}))
                a8_case(lambda p: p["spec"].update({"hostPID": True}))
                a8_case(lambda p: p["spec"].update({"hostIPC": True}))
                a8_case(lambda p: p["spec"]["containers"][0].update({"ports": [{"containerPort": 8080, "hostPort": 8080}]}))
                a8_case(lambda p: p["spec"]["securityContext"].update({"windowsOptions": {"hostProcess": True}}))
                a8_case(lambda p: p["spec"]["containers"][0]["securityContext"].update({"allowPrivilegeEscalation": True}))
                a8_case(lambda p: p["spec"]["containers"][0]["securityContext"].pop("allowPrivilegeEscalation"))
                a8_case(lambda p: p["spec"]["containers"][0]["securityContext"]["capabilities"].update({"drop": ["NET_RAW"]}))
                a8_case(lambda p: p["spec"]["containers"][0]["securityContext"]["capabilities"].update({"add": ["NET_RAW"]}))
                a8_case(lambda p: p["spec"]["containers"][0]["securityContext"]["capabilities"].update({"add": ["NET_BIND_SERVICE"]}))
                a8_case(lambda p: p["spec"]["securityContext"].update({"runAsNonRoot": False}))
                a8_case(lambda p: p["spec"]["securityContext"].pop("runAsNonRoot"))
                a8_case(lambda p: p["spec"]["securityContext"].update({"runAsUser": 0}))
                a8_case(lambda p: p["spec"]["containers"][0]["securityContext"].update({"runAsUser": 0}))
                a8_case(lambda p: p["spec"]["securityContext"].update({"seccompProfile": {"type": "Unconfined"}}))
                a8_case(lambda p: p["spec"]["securityContext"].pop("seccompProfile"))
                a8_case(lambda p: p["spec"].update({"volumes": [{"name": "hp", "hostPath": {"path": "/"}}]}))
                a8_case(lambda p: p["spec"].update({"volumes": [{"name": "n", "nfs": {"server": "198.51.100.1", "path": "/"}}]}))
                a8_case(lambda p: p["spec"].update({"volumes": [{"name": "i", "iscsi": {"targetPortal": "198.51.100.2"}}]}))
                a8_case(lambda p: p["spec"].update({"volumes": [{"name": "c", "csi": {"driver": "ebs.csi.aws.com", "readOnly": True}}]}))
                a8_case(lambda p: p["spec"].update({"volumes": [{"name": "c", "csi": {"driver": "csi.spiffe.io", "readOnly": False}}]}))
                a8_case(lambda p: p["spec"].update({"volumes": [{"name": "c", "csi": {"driver": "csi.spiffe.io"}}]}))
                a8_case(lambda p: p["spec"].update({"volumes": [{"name": "c", "csi": {"driver": "csi.spiffe.io", "readOnly": True, "nodePublishSecretRef": {"name": "s"}}}]}))
                a8_case(lambda p: p["spec"]["securityContext"].update({"sysctls": [{"name": "kernel.msgmax", "value": "65536"}]}))
                a8_case(lambda p: p["spec"]["containers"][0]["securityContext"].update({"procMount": "Unmasked"}))
                a8_case(lambda p: p["spec"]["securityContext"].update({"seLinuxOptions": {"type": "spc_t"}}))
                a8_case(lambda p: p["spec"]["securityContext"].update({"seLinuxOptions": {"user": "root"}}))
                a8_case(lambda p: p["spec"]["securityContext"].update({"appArmorProfile": {"type": "Unconfined"}}))
                a8_case(lambda p: p["metadata"].update({"annotations": {"container.apparmor.security.beta.kubernetes.io/app": "unconfined"}}))
                # InitContainer and EphemeralContainer bypasses
                a8_case(lambda p: p["spec"].update({"initContainers": [{"name": "init", "image": "x", "securityContext": {"privileged": True}}]}))
                a8_case(
                    lambda p: p["spec"].update({"ephemeralContainers": [{"name": "dbg", "image": "x", "securityContext": {"privileged": True, "allowPrivilegeEscalation": True}}]}),
                    resource="pods/ephemeralcontainers",
                    op="UPDATE",
                )
                # CoreDNS Service selector spoofing bypasses
                a8_case(lambda p: p["metadata"]["labels"].update({"app.kubernetes.io/name": "coredns"}))
                a8_case(lambda p: p["metadata"]["labels"].update({f"{prefix}/component": "coredns"}))

            # --- Delivery Secret guard bypasses (including M4 server-URL hijack checks) ---
            with self.subTest(env=env_name, rule="DELIVERY_SECRET"):
                expected_server_b64 = base64.b64encode(
                    f"https://vc-{stream}.stream-{stream}.svc:443".encode("utf-8")
                ).decode("ascii")
                incluster_server_b64 = base64.b64encode(b"https://kubernetes.default.svc").decode("ascii")
                foreign_server_b64 = base64.b64encode(b"https://vc-other.stream-other.svc:443").decode("ascii")

                argocd_sec = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "argocd-secret"}}
                labeled_argocd = {
                    "apiVersion": "v1", "kind": "Secret",
                    "metadata": {"name": "argocd-secret", "labels": {"argocd.argoproj.io/secret-type": "cluster"}},
                    "data": {"server": expected_server_b64},
                }
                unlabeled_ws = {
                    "apiVersion": "v1", "kind": "Secret",
                    "metadata": {"name": f"workspace-cluster-{stream}"},
                    "data": {"server": expected_server_b64},
                }
                labeled_ws = {
                    "apiVersion": "v1", "kind": "Secret",
                    "metadata": {"name": f"workspace-cluster-{stream}", "labels": {"argocd.argoproj.io/secret-type": "cluster"}},
                    "data": {"server": expected_server_b64},
                }
                missing_server_ws = {
                    "apiVersion": "v1", "kind": "Secret",
                    "metadata": {"name": f"workspace-cluster-{stream}", "labels": {"argocd.argoproj.io/secret-type": "cluster"}},
                }
                hijack_incluster_ws = {
                    "apiVersion": "v1", "kind": "Secret",
                    "metadata": {"name": f"workspace-cluster-{stream}", "labels": {"argocd.argoproj.io/secret-type": "cluster"}},
                    "data": {"server": incluster_server_b64},
                }
                hijack_foreign_ws = {
                    "apiVersion": "v1", "kind": "Secret",
                    "metadata": {"name": f"workspace-cluster-{stream}", "labels": {"argocd.argoproj.io/secret-type": "cluster"}},
                    "data": {"server": foreign_server_b64},
                }
                empty_suffix = {
                    "apiVersion": "v1", "kind": "Secret",
                    "metadata": {"name": "workspace-cluster-", "labels": {"argocd.argoproj.io/secret-type": "cluster"}},
                    "data": {"server": expected_server_b64},
                }

                for op, obj, old_obj in (
                    ("CREATE", argocd_sec, None),
                    ("CREATE", unlabeled_ws, None),
                    ("CREATE", empty_suffix, None),
                    ("CREATE", missing_server_ws, None),
                    ("CREATE", hijack_incluster_ws, None),
                    ("CREATE", hijack_foreign_ws, None),
                    ("UPDATE", labeled_argocd, argocd_sec),
                    ("UPDATE", labeled_ws, unlabeled_ws),
                    ("UPDATE", unlabeled_ws, labeled_ws),
                    ("UPDATE", hijack_incluster_ws, labeled_ws),
                    ("UPDATE", hijack_foreign_ws, labeled_ws),
                    ("DELETE", None, argocd_sec),
                    ("DELETE", None, unlabeled_ws),
                ):
                    denials = evaluate_admission(
                        policies, bindings, resource="secrets", operation=op,
                        obj=obj, old_obj=old_obj, namespace_obj=ns_delivery, username=ctrl_user,
                    )
                    self.assertEqual([d[0] for d in denials], ["workspace-admission-delivery-secrets"])

    # ------------------------------------------------------------------
    # 3. Planted-fault tests proving weakening ANY rule (A1-A8 + delivery) lets bypass through
    # ------------------------------------------------------------------
    def test_planted_faults_across_all_rules_fail_detection(self) -> None:
        inst = self.nordwerk_doc["installation"]
        base_policies, base_bindings = split_policies_and_bindings(self.nordwerk_docs)
        ns_obj = self._stream_ns(inst, "lagerplanung", pool="shared", runtime="default", uses_kernel=True)
        ns_own_sand = self._stream_ns(inst, "pruefstand", pool="own", runtime="sandboxed", uses_kernel=True)
        ns_delivery = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": inst["delivery"]["namespace"], "labels": {}}}
        ctrl_user = f"system:serviceaccount:{inst['controller']['namespace']}:{inst['controller']['serviceAccount']}"

        with self.subTest(planted_fault="A1 weaken nodeName check"):
            mut_p = copy.deepcopy(base_policies)
            mut_p["workspace-admission-a1-placement"]["spec"]["validations"][2]["expression"] = "true"
            bypass_pod = self._valid_pod(inst, "lagerplanung")
            bypass_pod["spec"]["nodeName"] = "host-cp-01"
            self.assertEqual(
                evaluate_admission(mut_p, base_bindings, resource="pods", operation="CREATE", obj=bypass_pod, namespace_obj=ns_obj),
                [],
            )

        with self.subTest(planted_fault="M1 drop syncer-SA marker requirement"):
            mut_p = copy.deepcopy(base_policies)
            for pname in (
                "workspace-admission-a1-placement",
                "workspace-admission-a2-runtime",
                "workspace-admission-a3-priority",
                "workspace-admission-a5-task-label",
                "workspace-admission-a7-grace-period",
                "workspace-admission-a8-pod-security-csi",
            ):
                for val in mut_p[pname]["spec"]["validations"]:
                    val["expression"] = re.sub(
                        r'\(!\(request\.userInfo\.username in \[[^\]]+\]\) \|\| variables\.hasMarker\) && ',
                        "",
                        val["expression"],
                    )
            unmarked_cp = self._valid_pod(inst, "lagerplanung", synced=False)
            self.assertEqual(
                evaluate_admission(
                    mut_p, base_bindings, resource="pods", operation="CREATE",
                    obj=unmarked_cp, namespace_obj=ns_obj,
                    username="system:serviceaccount:stream-lagerplanung:vc-lagerplanung",
                ),
                [],
            )

        with self.subTest(planted_fault="A2 allow unlisted runtime"):
            mut_p = copy.deepcopy(base_policies)
            mut_p["workspace-admission-a2-runtime"]["spec"]["validations"][2]["expression"] = "true"
            bypass_pod = self._valid_pod(inst, "pruefstand", pool="own", runtime="sandboxed", runtime_class="runc")
            self.assertEqual(
                evaluate_admission(mut_p, base_bindings, resource="pods", operation="CREATE", obj=bypass_pod, namespace_obj=ns_own_sand),
                [],
            )

        with self.subTest(planted_fault="A3 allow workspace-control-plane priority on synced pod"):
            mut_p = copy.deepcopy(base_policies)
            mut_p["workspace-admission-a3-priority"]["spec"]["validations"][2]["expression"] = "true"
            bypass_pod = self._valid_pod(inst, "lagerplanung")
            bypass_pod["spec"]["priorityClassName"] = "workspace-control-plane"
            self.assertEqual(
                evaluate_admission(mut_p, base_bindings, resource="pods", operation="CREATE", obj=bypass_pod, namespace_obj=ns_obj),
                [],
            )

        with self.subTest(planted_fault="A4 allow LoadBalancer Service"):
            mut_p = copy.deepcopy(base_policies)
            mut_p["workspace-admission-a4-services"]["spec"]["validations"][1]["expression"] = "true"
            lb_svc = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "lb"}, "spec": {"type": "LoadBalancer"}}
            self.assertEqual(
                evaluate_admission(mut_p, base_bindings, resource="services", operation="CREATE", obj=lb_svc, namespace_obj=ns_obj),
                [],
            )

        with self.subTest(planted_fault="A5 allow betrieb task label"):
            mut_p = copy.deepcopy(base_policies)
            expr = mut_p["workspace-admission-a5-task-label"]["spec"]["validations"][2]["expression"]
            mut_p["workspace-admission-a5-task-label"]["spec"]["validations"][2]["expression"] = expr.replace(
                'variables.task != "betrieb" && ', ""
            )
            bypass_pod = self._valid_pod(inst, "lagerplanung", task="betrieb")
            self.assertEqual(
                evaluate_admission(mut_p, base_bindings, resource="pods", operation="CREATE", obj=bypass_pod, namespace_obj=ns_obj),
                [],
            )

        with self.subTest(planted_fault="A6 drop deletion-approved check"):
            mut_p = copy.deepcopy(base_policies)
            mut_p["workspace-admission-a6-namespace-guard"]["spec"]["validations"][0]["expression"] = "oldObject != null"
            self.assertEqual(
                evaluate_admission(mut_p, base_bindings, resource="namespaces", operation="DELETE", old_obj=ns_obj),
                [],
            )

        with self.subTest(planted_fault="A7 allow grace period 300"):
            mut_p = copy.deepcopy(base_policies)
            mut_p["workspace-admission-a7-grace-period"]["spec"]["validations"][2]["expression"] = "true"
            bypass_pod = self._valid_pod(inst, "lagerplanung", grace=300)
            self.assertEqual(
                evaluate_admission(mut_p, base_bindings, resource="pods", operation="CREATE", obj=bypass_pod, namespace_obj=ns_obj),
                [],
            )

        with self.subTest(planted_fault="A8 allow writable csi.spiffe.io"):
            mut_p = copy.deepcopy(base_policies)
            expr = mut_p["workspace-admission-a8-pod-security-csi"]["spec"]["validations"][9]["expression"]
            mut_p["workspace-admission-a8-pod-security-csi"]["spec"]["validations"][9]["expression"] = expr.replace(
                " && has(v.csi.readOnly) && v.csi.readOnly == true", ""
            )
            bypass_pod = self._valid_pod(
                inst, "lagerplanung", volumes=[{"name": "spiffe", "csi": {"driver": "csi.spiffe.io", "readOnly": False}}]
            )
            self.assertEqual(
                evaluate_admission(mut_p, base_bindings, resource="pods", operation="CREATE", obj=bypass_pod, namespace_obj=ns_obj),
                [],
            )

        with self.subTest(planted_fault="Delivery Secret guard drop oldObject check on UPDATE"):
            mut_p = copy.deepcopy(base_policies)
            expr = mut_p["workspace-admission-delivery-secrets"]["spec"]["validations"][0]["expression"]
            mut_p["workspace-admission-delivery-secrets"]["spec"]["validations"][0]["expression"] = expr.replace(
                "variables.oldValid && variables.newValid", "variables.newValid"
            )
            old_unlabeled = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "workspace-cluster-lagerplanung"}}
            new_labeled = {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "workspace-cluster-lagerplanung", "labels": {"argocd.argoproj.io/secret-type": "cluster"}},
                "stringData": {"server": "https://vc-lagerplanung.stream-lagerplanung.svc:443"},
            }
            self.assertEqual(
                evaluate_admission(
                    mut_p, base_bindings, resource="secrets", operation="UPDATE",
                    obj=new_labeled, old_obj=old_unlabeled, namespace_obj=ns_delivery, username=ctrl_user,
                ),
                [],
            )

        with self.subTest(planted_fault="M4 Delivery Secret guard drop server-URL check"):
            mut_p = copy.deepcopy(base_policies)
            for var in mut_p["workspace-admission-delivery-secrets"]["spec"]["variables"]:
                if var["name"] == "newServerValid":
                    var["expression"] = "true"
            hijack = {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "workspace-cluster-lagerplanung", "labels": {"argocd.argoproj.io/secret-type": "cluster"}},
                "stringData": {"server": "https://kubernetes.default.svc"},
            }
            self.assertEqual(
                evaluate_admission(
                    mut_p, base_bindings, resource="secrets", operation="CREATE",
                    obj=hijack, namespace_obj=ns_delivery, username=ctrl_user,
                ),
                [],
            )

    # ------------------------------------------------------------------
    # 4. Penetration harness (--dry-run, Lease expiry, CEL parity)
    # ------------------------------------------------------------------
    def test_penetration_harness_dry_run_lease_and_cel_parity(self) -> None:
        # Lease expiration pure logic
        now = datetime(2026, 11, 24, 12, 0, 0, tzinfo=timezone.utc)
        self.assertTrue(PENETRATION.lease_is_expired({"spec": {}}, now))
        self.assertTrue(PENETRATION.lease_is_expired({"spec": {"holderIdentity": ""}}, now))
        self.assertFalse(
            PENETRATION.lease_is_expired(
                {
                    "spec": {
                        "holderIdentity": "other-runner",
                        "leaseDurationSeconds": 300,
                        "renewTime": (now - timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                },
                now,
            )
        )
        self.assertTrue(
            PENETRATION.lease_is_expired(
                {
                    "spec": {
                        "holderIdentity": "stale-runner",
                        "leaseDurationSeconds": 300,
                        "renewTime": (now - timedelta(seconds=301)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                },
                now,
            )
        )

        # CLI --dry-run across both disjoint fixtures & multiple Stream axes
        combos = (
            (self.nordwerk_path, self.nordwerk_doc["installation"], self.nordwerk_docs, "lagerplanung", "shared", "default", True),
            (self.nordwerk_path, self.nordwerk_doc["installation"], self.nordwerk_docs, "werkstatt", "own", "default", False),
            (self.suedlicht_path, self.suedlicht_doc["installation"], self.suedlicht_docs, "beacon-lab", "own", "sandboxed", True),
        )
        for inst_path, inst, docs, stream, pool, runtime, uses_kernel in combos:
            with self.subTest(stream=stream, pool=pool, runtime=runtime, uses_kernel=uses_kernel):
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(PENETRATION_SCRIPT_PATH),
                        "--installation",
                        str(inst_path),
                        "--stream",
                        stream,
                        "--pool",
                        pool,
                        "--runtime",
                        runtime,
                        "--uses-kernel",
                        "true" if uses_kernel else "false",
                        "--dry-run",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                report = json.loads(proc.stdout)
                self.assertEqual(report["mode"], "dry-run")
                self.assertEqual(report["lease"], "workspace-ci/workspace-dev-host")
                self.assertGreaterEqual(report["probeCount"], 25)
                expected_rules = {"ALL", "A1", "A2", "A3", "A4", "A6", "A7", "A8", "DELIVERY_SECRET"}
                if uses_kernel:
                    expected_rules.add("A5")
                self.assertTrue(expected_rules.issubset(set(report["rulesCovered"])))

                # Execute EVERY probe case's manifest (translated as host-synced where target == vcluster)
                # against our ACTUAL rendered CEL policies to guarantee 100% parity!
                policies, bindings = split_policies_and_bindings(docs)
                cfg = PENETRATION.config_from_installation_file(
                    inst_path, stream_name=stream, pool=pool, runtime=runtime, uses_kernel=uses_kernel
                )
                ns_stream = self._stream_ns(inst, stream, pool=pool, runtime=runtime, uses_kernel=uses_kernel)
                ns_delivery = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": inst["delivery"]["namespace"], "labels": {}}}

                for case in PENETRATION.build_probe_plan(cfg):
                    if case.operation == "DELETE" and case.resource_kind == "Namespace":
                        denials = evaluate_admission(policies, bindings, resource="namespaces", operation="DELETE", old_obj=ns_stream)
                    elif case.resource_kind == "Secret":
                        denials = evaluate_admission(
                            policies, bindings, resource="secrets", operation=case.operation,
                            obj=case.manifest, namespace_obj=ns_delivery,
                            username=case.impersonate_user or "system:admin",
                        )
                    elif case.resource_kind == "Service":
                        denials = evaluate_admission(
                            policies, bindings, resource="services", operation=case.operation,
                            obj=case.manifest, namespace_obj=ns_stream,
                        )
                    else:
                        pod = copy.deepcopy(case.manifest)
                        assert pod is not None
                        if case.target == "vcluster":
                            # Simulate vCluster syncer translating virtual Pod onto the host namespace
                            # with its enforced workload priority and pool nodeSelector.
                            pod["metadata"]["namespace"] = cfg.host_namespace
                            pod["metadata"].setdefault("labels", {})["vcluster.loft.sh/managed-by"] = cfg.syncer_marker
                            pod["spec"]["priorityClassName"] = "workspace-workload"
                            merged_ns = dict(pod["spec"].get("nodeSelector", {}))
                            merged_ns.update(cfg.expected_workload_node_selector)
                            pod["spec"]["nodeSelector"] = merged_ns
                        denials = evaluate_admission(
                            policies, bindings, resource="pods", operation=case.operation,
                            obj=pod, namespace_obj=ns_stream,
                            username=case.impersonate_user or "system:admin",
                        )

                    if case.expect_allowed:
                        self.assertEqual(denials, [], f"{case.probe_id} unexpectedly denied: {denials}")
                    else:
                        self.assertIn(
                            case.expected_policy,
                            [d[0] for d in denials],
                            f"{case.probe_id}: expected {case.expected_policy} in {denials}",
                        )

    def test_penetration_harness_review_hardening_h1_h2_m2_m3_l3_l4(self) -> None:
        cfg = PENETRATION.config_from_installation_file(
            self.nordwerk_path, stream_name="lagerplanung", pool="shared", runtime="default", uses_kernel=True
        )
        plan = PENETRATION.build_probe_plan(cfg)

        # L3: no shell command on pause pods; delivery-valid-cluster-secret uses non-colliding probe-valid name.
        valid_pod_case = next(c for c in plan if c.probe_id == "positive-valid-workload-pod")
        self.assertNotIn("command", valid_pod_case.manifest["spec"]["containers"][0])
        valid_sec_case = next(c for c in plan if c.probe_id == "delivery-valid-cluster-secret")
        self.assertEqual(valid_sec_case.resource_name, "workspace-cluster-probe-valid")
        self.assertEqual(
            valid_sec_case.manifest["stringData"]["server"],
            "https://vc-probe-valid.stream-probe-valid.svc:443",
        )

        # M3: A1/A2/A3 bypass probes run directly as host-dry-run with syncer marker (never masked by syncer overrides).
        for c in plan:
            if c.rule in {"A1", "A2", "A3"} and not c.expect_allowed:
                self.assertEqual(c.target, "host-dry-run", f"{c.probe_id} should run as host-dry-run")

        # L4: audit_installed_policies catches missing policies and typeChecking expressionWarnings.
        all_ok_doc = {
            "items": [
                {"metadata": {"name": name}, "status": {"typeChecking": {}}}
                for name in PENETRATION.REQUIRED_POLICY_NAMES
            ]
        }
        self.assertEqual(PENETRATION.audit_installed_policies(all_ok_doc), [])
        missing_doc = {"items": all_ok_doc["items"][:-1]}
        self.assertTrue(any("MISSING_POLICY" in e for e in PENETRATION.audit_installed_policies(missing_doc)))
        warn_doc = copy.deepcopy(all_ok_doc)
        warn_doc["items"][0]["status"]["typeChecking"]["expressionWarnings"] = [{"warning": "field typo"}]
        self.assertTrue(any("TYPECHECK_WARNINGS" in e for e in PENETRATION.audit_installed_policies(warn_doc)))

        # H2: immediate refusal inside vCluster WITHOUT the expected host policy name MUST FAIL (not false-pass).
        a8_case = next(c for c in plan if c.probe_id == "a8-bypass-privileged")
        with mock.patch.object(
            PENETRATION,
            "_run_kubectl",
            return_value=subprocess.CompletedProcess(
                ["kubectl"], 1, "", "pods forbidden: violates PodSecurity restricted:latest"
            ),
        ):
            res = PENETRATION._execute_vcluster_probe(a8_case, cfg, "/dev/null", "/dev/null", sync_wait_seconds=1)
            self.assertFalse(res.passed)
            self.assertIn("INCONCLUSIVE", res.detail)

        # H1 + M3: vCluster probe filters Events by involvedObject.uid and host objects by label selector (not name).
        seen_cmds: list[list[str]] = []

        def fake_kctl(kubeconfig: str | None, args: list[str], *, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(args)
            if args[:2] == ["create", "-f"]:
                return subprocess.CompletedProcess(args, 0, json.dumps({"metadata": {"uid": "uid-fresh-123"}}), "")
            if args[:2] == ["get", "pod"]:
                return subprocess.CompletedProcess(args, 0, json.dumps({"items": []}), "")
            if args[:2] == ["get", "events"]:
                return subprocess.CompletedProcess(
                    args,
                    0,
                    json.dumps(
                        {
                            "items": [
                                {
                                    "reason": "SyncError",
                                    "message": "denied by workspace-admission-a8-pod-security-csi",
                                }
                            ]
                        }
                    ),
                    "",
                )
            return subprocess.CompletedProcess(args, 0, "", "")

        with mock.patch.object(PENETRATION, "_run_kubectl", side_effect=fake_kctl):
            with mock.patch.object(PENETRATION.time, "sleep", return_value=None):
                res = PENETRATION._execute_vcluster_probe(a8_case, cfg, "/dev/null", "/dev/null", sync_wait_seconds=1)
        self.assertTrue(res.passed, res.detail)
        self.assertTrue(
            any("involvedObject.uid=uid-fresh-123" in " ".join(cmd) for cmd in seen_cmds),
            f"expected UID-scoped Event query, saw: {seen_cmds}",
        )
        self.assertTrue(
            any("-l vcluster.loft.sh/managed-by=vc-lagerplanung,workspace-probe-run=" in " ".join(cmd) for cmd in seen_cmds),
            f"expected hash-safe label-selector host lookup, saw: {seen_cmds}",
        )

        # M2: cooperative Lease mode verifies/renews caller's holderIdentity and does NOT clear it on exit.
        lease_doc = {
            "apiVersion": "coordination.k8s.io/v1",
            "kind": "Lease",
            "metadata": {"name": "workspace-dev-host", "namespace": "workspace-ci", "resourceVersion": "7"},
            "spec": {"holderIdentity": "parent-harness-42", "leaseDurationSeconds": 300},
        }
        lease_writes: list[dict[str, Any]] = []

        def fake_lease_kctl(kubeconfig: str | None, args: list[str], *, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
            if args[:2] == ["get", "namespace"]:
                return subprocess.CompletedProcess(args, 0, "namespace/workspace-ci", "")
            if args[:2] == ["get", "lease"]:
                return subprocess.CompletedProcess(args, 0, json.dumps(lease_doc), "")
            if args[:2] == ["replace", "-f"] and stdin_text:
                lease_writes.append(json.loads(stdin_text))
                return subprocess.CompletedProcess(args, 0, stdin_text, "")
            return subprocess.CompletedProcess(args, 0, "", "")

        with mock.patch.object(PENETRATION, "_run_kubectl", side_effect=fake_lease_kctl):
            with PENETRATION.HostLeaseLock(None, existing_holder_id="parent-harness-42") as lock:
                lock.renew()
        self.assertEqual(len(lease_writes), 2)
        self.assertTrue(all(w["spec"]["holderIdentity"] == "parent-harness-42" for w in lease_writes))

    def test_gateway_budget_policy_vap_enforces_positive_and_bypass_cases(self) -> None:
        cfg = copy.deepcopy(self.nordwerk_doc)
        cfg["installation"]["budgets"] = {"required": True}
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as fh:
            yaml.safe_dump(cfg, fh, sort_keys=False)
            tmp_path = Path(fh.name)
        try:
            docs = render_chart(tmp_path, release_name="nw-budget-vap")
        finally:
            tmp_path.unlink(missing_ok=True)

        policies, bindings = split_policies_and_bindings(docs)
        vap_name = "workspace-admission-gateway-budget-policies"
        self.assertIn(vap_name, policies)
        self.assertIn(vap_name, bindings)
        vap = policies[vap_name]
        self.assertEqual(list(self.vap_validator.iter_errors(vap)), [])
        self.assertEqual(list(self.vapb_validator.iter_errors(bindings[vap_name])), [])
        for cond in vap["spec"].get("matchConditions", []):
            parse_cel(cond["expression"])
        for var in vap["spec"].get("variables", []):
            parse_cel(var["expression"])
        for val in vap["spec"]["validations"]:
            parse_cel(val["expression"])

        inst = cfg["installation"]
        gw_ns_name = inst["core"]["gateway"]["service"].split("/")[0]
        trust_domain = inst["core"]["trustDomain"]
        rls = inst["core"]["gateway"]["tokenLimitService"]
        inst_tokens = int(inst["modelTokensPerDay"])
        ctrl_user = f"system:serviceaccount:{inst['controller']['namespace']}:{inst['controller']['serviceAccount']}"

        # R2 CRD parity: every spec and spec.traffic property in AgentgatewayPolicy CRD is either
        # explicitly validated or explicitly negated by workspace-admission-gateway-budget-policies.
        crd_path = REPO_ROOT / "deploy" / "throwaway-gateway" / "crds" / "agentgateway-agentgatewaypolicies.yaml"
        crd = yaml.safe_load(crd_path.read_text(encoding="utf-8"))
        crd_spec_props = set(
            crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"].keys()
        )
        crd_traffic_props = set(
            crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["traffic"]["properties"].keys()
        )
        vap_vars = {v["name"]: v["expression"] for v in vap["spec"]["variables"]}
        for spec_key in sorted(crd_spec_props - {"targetRefs", "traffic"}):
            self.assertIn(f"!has(object.spec.{spec_key})", vap_vars["newSpecValid"])
        for traffic_key in sorted(crd_traffic_props - {"authorization", "directResponse", "rateLimit", "transformation"}):
            self.assertIn(f"!has(object.spec.traffic.{traffic_key})", vap_vars["newTrafficValid"])
        ns_gw = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": gw_ns_name, "labels": {}}}
        stream = "lagerplanung"
        spiffe_expr = (
            f"has(source.spiffeId) && source.spiffeId == 'spiffe://{trust_domain}/stream/{stream}' "
            f"&& (!has(source.unverifiedWorkload) || source.unverifiedWorkload.namespace == 'stream-{stream}')"
        )

        def make_429_policy(*, hosted: bool = True) -> dict[str, Any]:
            targets = []
            if hosted:
                targets.append({
                    "group": "gateway.networking.k8s.io",
                    "kind": "HTTPRoute",
                    "name": f"workspace-stream-{stream}-models",
                    "sectionName": "hosted-models",
                })
            targets.append({
                "group": "gateway.networking.k8s.io",
                "kind": "HTTPRoute",
                "name": f"workspace-stream-{stream}-models",
                "sectionName": "self-hosted-models",
            })
            return {
                "apiVersion": "agentgateway.dev/v1alpha1",
                "kind": "AgentgatewayPolicy",
                "metadata": {
                    "name": f"workspace-budget-stream-{stream}",
                    "namespace": gw_ns_name,
                    "labels": {
                        "app.kubernetes.io/managed-by": "workspace-controller",
                        "app.kubernetes.io/component": "budget-enforcement",
                    },
                },
                "spec": {
                    "targetRefs": targets,
                    "traffic": {
                        "authorization": {"action": "Require", "policy": {"matchExpressions": [spiffe_expr]}},
                        "directResponse": {
                            "status": 429,
                            "headers": [
                                {"name": "content-type", "value": "'application/json'"},
                                {"name": "x-agw-verified-stream", "value": f"'{stream}'"},
                            ],
                            "body": f'{{"error":"epic_budget_exceeded","attributedStream":"{stream}"}}',
                        },
                    },
                },
            }

        def make_cap_policy(*, hosted: bool = True) -> dict[str, Any]:
            pol = make_429_policy(hosted=hosted)
            pol["spec"]["traffic"] = {
                "authorization": {"action": "Require", "policy": {"matchExpressions": [spiffe_expr]}},
                "transformation": {
                    "response": {
                        "set": [{"name": "x-agw-verified-stream", "value": f"'{stream}'"}],
                    },
                },
                "rateLimit": {
                    "global": {
                        "domain": rls["domain"],
                        "failureMode": "FailClosed",
                        "backendRef": {
                            "group": "",
                            "kind": "Service",
                            "name": rls["name"],
                            "port": int(rls["port"]),
                        },
                        "descriptors": [
                            {
                                "unit": "Tokens",
                                "entries": [{"name": "stream", "expression": f"'{stream}'"}],
                                "limitOverride": '{"unit":"day","requestsPerUnit":250000}',
                            },
                            {
                                "unit": "Tokens",
                                "entries": [{"name": "installation", "expression": "'all'"}],
                                "limitOverride": f'{{"unit":"day","requestsPerUnit":{inst_tokens}}}',
                            },
                        ],
                    },
                },
            }
            return pol

        def eval_gw(
            op: str,
            obj: dict[str, Any] | None = None,
            old_obj: dict[str, Any] | None = None,
            user: str = ctrl_user,
        ) -> list[tuple[str, str]]:
            return evaluate_admission(
                policies,
                bindings,
                resource="agentgatewaypolicies",
                operation=op,
                obj=obj,
                old_obj=old_obj,
                namespace_obj=ns_gw,
                username=user,
                request_namespace=gw_ns_name,
            )

        # Positive controls: CREATE/UPDATE/DELETE for 429 (2 & 1 targetRefs) and ProjectedTokenCap.
        p429_2 = make_429_policy(hosted=True)
        p429_1 = make_429_policy(hosted=False)
        pcap = make_cap_policy(hosted=True)
        self.assertEqual(eval_gw("CREATE", obj=p429_2), [])
        self.assertEqual(eval_gw("CREATE", obj=p429_1), [])
        self.assertEqual(eval_gw("CREATE", obj=pcap), [])
        self.assertEqual(eval_gw("UPDATE", obj=p429_2, old_obj=pcap), [])
        self.assertEqual(eval_gw("UPDATE", obj=pcap, old_obj=p429_2), [])
        self.assertEqual(eval_gw("DELETE", old_obj=p429_2), [])
        # Non-controller caller (e.g., Argo CD) mutating gateway-owned policies is outside matchCondition.
        argocd_pol = {"apiVersion": "agentgateway.dev/v1alpha1", "kind": "AgentgatewayPolicy", "metadata": {"name": "workspace-gateway-prerouting"}}
        self.assertEqual(eval_gw("UPDATE", obj=argocd_pol, old_obj=argocd_pol, user="system:serviceaccount:argocd-sys:argocd-application-controller"), [])

        # Bypass cases that MUST all be denied by workspace-admission-gateway-budget-policies.
        bypasses: list[tuple[str, str, dict[str, Any] | None, dict[str, Any] | None]] = []

        # 1. Authorization weakening / spoofing
        b = make_429_policy(); b["spec"]["traffic"]["authorization"]["action"] = "Allow"
        bypasses.append(("authz-allow", "CREATE", b, None))
        b = make_429_policy(); b["spec"]["traffic"]["authorization"]["policy"]["matchExpressions"] = ["true"]
        bypasses.append(("authz-true", "CREATE", b, None))
        b = make_429_policy(); b["spec"]["traffic"]["authorization"]["policy"]["matchExpressions"] = [spiffe_expr.replace(stream, "other")]
        bypasses.append(("authz-other-stream", "CREATE", b, None))
        b = make_429_policy(); b["spec"]["traffic"]["authorization"]["policy"]["matchExpressions"].append("true")
        bypasses.append(("authz-extra-expr", "CREATE", b, None))

        # 2. Neither directResponse nor rateLimit, or BOTH present
        b = make_429_policy(); del b["spec"]["traffic"]["directResponse"]
        bypasses.append(("neither-429-nor-rl", "CREATE", b, None))
        b = make_cap_policy(); b["spec"]["traffic"]["directResponse"] = make_429_policy()["spec"]["traffic"]["directResponse"]
        bypasses.append(("both-429-and-rl", "CREATE", b, None))

        # 3. DirectResponse status/conditional/bodyExpression/header/transformation bypasses
        b = make_429_policy(); b["spec"]["traffic"]["directResponse"]["status"] = 200
        bypasses.append(("429-status-200", "CREATE", b, None))
        b = make_429_policy(); b["spec"]["traffic"]["directResponse"]["bodyExpression"] = "request.headers['x-secret']"
        bypasses.append(("429-body-expr", "CREATE", b, None))
        b = make_429_policy(); b["spec"]["traffic"]["directResponse"]["conditional"] = [{"condition": "true", "policy": {"status": 200}}]
        bypasses.append(("429-conditional", "CREATE", b, None))
        b = make_429_policy(); b["spec"]["traffic"]["directResponse"]["headers"][1]["value"] = "'other'"
        bypasses.append(("429-spoofed-stream-hdr", "CREATE", b, None))
        b = make_429_policy(); b["spec"]["traffic"]["transformation"] = {"response": {"set": [{"name": "x-agw-verified-stream", "value": f"'{stream}'"}]}}
        bypasses.append(("429-with-transform", "CREATE", b, None))

        # 4. Transformation request injection / wrong header / missing transformation on rateLimit
        b = make_cap_policy(); b["spec"]["traffic"]["transformation"]["request"] = {"set": [{"name": "authorization", "value": "'Bearer evil'"}]}
        bypasses.append(("transform-request-inject", "CREATE", b, None))
        b = make_cap_policy(); b["spec"]["traffic"]["transformation"]["response"]["set"][0]["value"] = "'other'"
        bypasses.append(("transform-wrong-stream", "CREATE", b, None))
        b = make_cap_policy(); b["spec"]["traffic"]["transformation"]["response"]["add"] = [{"name": "x-extra", "value": "'1'"}]
        bypasses.append(("transform-response-add", "CREATE", b, None))
        b = make_cap_policy(); del b["spec"]["traffic"]["transformation"]
        bypasses.append(("rl-missing-transform", "CREATE", b, None))

        # 5. RateLimit FailOpen / wrong backendRef / namespace / local / url / descriptors / cost / limitOverride
        b = make_cap_policy(); b["spec"]["traffic"]["rateLimit"]["global"]["failureMode"] = "FailOpen"
        bypasses.append(("rl-fail-open", "CREATE", b, None))
        b = make_cap_policy(); b["spec"]["traffic"]["rateLimit"]["global"]["backendRef"]["name"] = "evil-rls"
        bypasses.append(("rl-wrong-svc-name", "CREATE", b, None))
        b = make_cap_policy(); b["spec"]["traffic"]["rateLimit"]["global"]["backendRef"]["port"] = 9999
        bypasses.append(("rl-wrong-svc-port", "CREATE", b, None))
        b = make_cap_policy(); b["spec"]["traffic"]["rateLimit"]["global"]["backendRef"]["namespace"] = "other-ns"
        bypasses.append(("rl-cross-ns-backend", "CREATE", b, None))
        b = make_cap_policy(); b["spec"]["traffic"]["rateLimit"]["global"]["domain"] = "other-domain"
        bypasses.append(("rl-wrong-domain", "CREATE", b, None))
        b = make_cap_policy(); b["spec"]["traffic"]["rateLimit"]["local"] = [{"tokens": 1000, "unit": "day"}]
        bypasses.append(("rl-local", "CREATE", b, None))
        b = make_cap_policy(); b["spec"]["traffic"]["rateLimit"]["global"]["url"] = "http://evil:8081"
        bypasses.append(("rl-url", "CREATE", b, None))
        b = make_cap_policy(); b["spec"]["traffic"]["rateLimit"]["global"]["descriptors"].pop()
        bypasses.append(("rl-missing-installation-desc", "CREATE", b, None))
        b = make_cap_policy(); b["spec"]["traffic"]["rateLimit"]["global"]["descriptors"][0]["cost"] = "0"
        bypasses.append(("rl-descriptor-zero-cost", "CREATE", b, None))
        b = make_cap_policy(); b["spec"]["traffic"]["rateLimit"]["global"]["descriptors"][1]["limitOverride"] = '{"unit":"day","requestsPerUnit":999999999}'
        bypasses.append(("rl-tampered-inst-cap", "CREATE", b, None))
        b = make_cap_policy(); b["spec"]["traffic"]["rateLimit"]["global"]["descriptors"][0]["limitOverride"] = '{"unit":"day","requestsPerUnit":0}'
        bypasses.append(("rl-zero-stream-cap", "CREATE", b, None))

        # 6. Disallowed spec/traffic fields
        b = make_429_policy(); b["spec"]["backend"] = {"tls": {}}
        bypasses.append(("spec-backend", "CREATE", b, None))
        b = make_429_policy(); b["spec"]["strategy"] = "Merge"
        bypasses.append(("spec-strategy", "CREATE", b, None))
        b = make_429_policy(); b["spec"]["traffic"]["phase"] = "PreRouting"
        bypasses.append(("traffic-phase", "CREATE", b, None))
        b = make_429_policy(); b["spec"]["traffic"]["extAuth"] = {"grpc": {}}
        bypasses.append(("traffic-extauth", "CREATE", b, None))

        # 7. Mutating or deleting non-budget policies (prerouting / base stream policy / missing labels)
        for foreign_name in ("workspace-gateway-prerouting", f"workspace-stream-{stream}"):
            foreign = copy.deepcopy(p429_2)
            foreign["metadata"]["name"] = foreign_name
            bypasses.append((f"create-{foreign_name}", "CREATE", foreign, None))
            bypasses.append((f"update-{foreign_name}", "UPDATE", foreign, foreign))
            bypasses.append((f"delete-{foreign_name}", "DELETE", None, foreign))
        unlabeled = copy.deepcopy(p429_2)
        unlabeled["metadata"]["labels"] = {}
        bypasses.append(("delete-unlabeled", "DELETE", None, unlabeled))

        # 7b. Owned workspace-budget-internal-<stream> DELETE stays permitted when internalGatewayName is disabled
        # (prevents stranded orphans on disable), while CREATE/UPDATE of internal policies remains denied!
        internal_orphan = copy.deepcopy(p429_2)
        internal_orphan["metadata"]["name"] = f"workspace-budget-internal-{stream}"
        self.assertEqual(eval_gw("DELETE", obj=None, old_obj=internal_orphan), [])
        bypasses.append(("create-internal-when-disabled", "CREATE", internal_orphan, None))

        for label, op, obj, old_obj in bypasses:
            with self.subTest(bypass=label):
                denials = eval_gw(op, obj=obj, old_obj=old_obj)
                self.assertIn(vap_name, [d[0] for d in denials], f"expected denial for {label}")

        # 8. Zero installation.modelTokensPerDay denies ProjectedTokenCap while admitting 429.
        cfg_zero = copy.deepcopy(cfg)
        cfg_zero["installation"]["modelTokensPerDay"] = 0
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as fh:
            yaml.safe_dump(cfg_zero, fh, sort_keys=False)
            zero_path = Path(fh.name)
        try:
            zero_docs = render_chart(zero_path, release_name="nw-budget-vap-zero")
        finally:
            zero_path.unlink(missing_ok=True)
        z_pol, z_bind = split_policies_and_bindings(zero_docs)
        self.assertEqual(
            evaluate_admission(
                z_pol, z_bind, resource="agentgatewaypolicies", operation="CREATE",
                obj=p429_2, namespace_obj=ns_gw, username=ctrl_user, request_namespace=gw_ns_name,
            ),
            [],
        )
        z_denials = evaluate_admission(
            z_pol, z_bind, resource="agentgatewaypolicies", operation="CREATE",
            obj=pcap, namespace_obj=ns_gw, username=ctrl_user, request_namespace=gw_ns_name,
        )
        self.assertIn(vap_name, [d[0] for d in z_denials])

    def test_a9_match_conditions_nil_namespace_object_and_pvc_binder_lifecycle(self) -> None:
        """A9 (NW-1) regression tests:
        - M1: matchConditions never dereference `namespaceObject` (Kubernetes passes nil during matchConditions),
          so cluster-wide Pods/Services/PVCs in unrelated namespaces (`kube-system`, `default`, `stream-*`) are unaffected.
        - M2: `data-schema-pg-db-0` PVC allows CREATE with unset volumeName and initial PV-binder UPDATE bind
          (`"" -> "<pv>"`) strictly for kube-controller-manager / persistent-volume-binder while blocking non-binder
          spoofing, rebinding, `storageClassName` mutation, and secondary PVC names.
        - M3: `namespaces/status` and `namespaces/finalize` block adapter-kind mutation and label stripping.
        """
        cfg = copy.deepcopy(self.nordwerk_doc)
        cfg["installation"]["core"]["adapters"] = {
            "adapterChart": "oci://registry.nordwerk.example.org/mirror/nexus/adapter:0.1.0@sha256:" + ("a" * 64),
            "spiffeHelperImage": "registry.nordwerk.example.org/mirror/spire/spiffe-helper:0.10.0@sha256:" + ("b" * 64),
            "podSecurityVersion": "v1.32",
            "nodeSelector": {"node-role.nordwerk.example.org/adapters": "true"},
            "declared": [{"name": "records-pg", "port": 8444, "kind": "schema-pg"}],
        }
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as fh:
            yaml.safe_dump(cfg, fh, sort_keys=False)
            vals_path = Path(fh.name)
        try:
            docs = render_chart(vals_path, release_name="nw-a9-lifecycle")
        finally:
            vals_path.unlink(missing_ok=True)
        policies, bindings = split_policies_and_bindings(docs)
        a9_names = (
            "workspace-admission-a9-adapter-namespaces",
            "workspace-admission-a9-adapter-pods",
            "workspace-admission-a9-adapter-services",
            "workspace-admission-a9-adapter-pvcs",
        )
        for name in a9_names:
            self.assertIn(name, policies)
            for cond in policies[name]["spec"].get("matchConditions", []):
                self.assertNotIn("namespaceObject", cond["expression"], f"{name} matchCondition must not reference namespaceObject")

        a9_policies = {n: policies[n] for n in a9_names}
        a9_bindings = {n: bindings[n] for n in a9_names}

        # M1: non-adapter namespaces (kube-system, default, stream-alpha) MUST pass matchConditions cleanly.
        for ns_name in ("kube-system", "default", "stream-alpha"):
            ns_obj = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns_name, "labels": {}}}
            pod = {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "sys-pod", "namespace": ns_name},
                "spec": {"serviceAccountName": "default", "containers": [{"name": "c", "image": "img"}]},
            }
            svc = {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "sys-svc", "namespace": ns_name},
                "spec": {"type": "NodePort", "ports": [{"port": 80}]},
            }
            pvc = {
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {"name": "arbitrary-pvc", "namespace": ns_name},
                "spec": {"accessModes": ["ReadWriteMany"], "resources": {"requests": {"storage": "500Gi"}}},
            }
            self.assertEqual(evaluate_admission(a9_policies, a9_bindings, resource="pods", operation="CREATE", obj=pod, namespace_obj=ns_obj), [])
            self.assertEqual(evaluate_admission(a9_policies, a9_bindings, resource="services", operation="CREATE", obj=svc, namespace_obj=ns_obj), [])
            self.assertEqual(evaluate_admission(a9_policies, a9_bindings, resource="persistentvolumeclaims", operation="CREATE", obj=pvc, namespace_obj=ns_obj), [])

        # M2: PVC lifecycle in adapter-records-pg (schema-pg).
        prefix = cfg["installation"]["labelPrefix"]
        spg_ns = {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "adapter-records-pg",
                "labels": {f"{prefix}/adapter": "records-pg", f"{prefix}/adapter-kind": "schema-pg"},
            },
        }
        unbound_pvc = {
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": "data-schema-pg-db-0", "namespace": "adapter-records-pg"},
            "spec": {
                "accessModes": ["ReadWriteOnce"],
                "storageClassName": "gp3-retain",
                "resources": {"requests": {"storage": "20Gi"}},
            },
        }
        bound_pvc = copy.deepcopy(unbound_pvc)
        bound_pvc["spec"]["volumeName"] = "pvc-00001111-2222-3333-4444-555566667777"

        # Valid CREATE
        self.assertEqual(
            evaluate_admission(a9_policies, a9_bindings, resource="persistentvolumeclaims", operation="CREATE", obj=unbound_pvc, namespace_obj=spg_ns),
            [],
        )
        # Valid initial bind UPDATE by both standard Kubernetes PV-binder principals
        for binder in (
            "system:serviceaccount:kube-system:persistent-volume-binder",
            "system:kube-controller-manager",
        ):
            self.assertEqual(
                evaluate_admission(
                    a9_policies, a9_bindings, resource="persistentvolumeclaims", operation="UPDATE",
                    obj=bound_pvc, old_obj=unbound_pvc, namespace_obj=spg_ns, username=binder,
                ),
                [],
                f"A9 MUST allow initial PV bind for {binder}",
            )
        # Denied: CREATE with pre-populated volumeName
        self.assertTrue(
            evaluate_admission(a9_policies, a9_bindings, resource="persistentvolumeclaims", operation="CREATE", obj=bound_pvc, namespace_obj=spg_ns),
        )
        # Denied: non-binder spoofing initial volumeName bind on UPDATE
        self.assertTrue(
            evaluate_admission(
                a9_policies, a9_bindings, resource="persistentvolumeclaims", operation="UPDATE",
                obj=bound_pvc, old_obj=unbound_pvc, namespace_obj=spg_ns, username="system:serviceaccount:adapter-records-pg:binding-adapter",
            ),
        )
        # Denied: mutating volumeName once already bound (even by PV binder)
        rebound_pvc = copy.deepcopy(bound_pvc)
        rebound_pvc["spec"]["volumeName"] = "pvc-evil-pv"
        self.assertTrue(
            evaluate_admission(
                a9_policies, a9_bindings, resource="persistentvolumeclaims", operation="UPDATE",
                obj=rebound_pvc, old_obj=bound_pvc, namespace_obj=spg_ns, username="system:kube-controller-manager",
            ),
        )
        # Denied (M4): clearing a bound volumeName back to "" or omitting it (even by PV binder)
        cleared_empty_pvc = copy.deepcopy(bound_pvc)
        cleared_empty_pvc["spec"]["volumeName"] = ""
        self.assertTrue(
            evaluate_admission(
                a9_policies, a9_bindings, resource="persistentvolumeclaims", operation="UPDATE",
                obj=cleared_empty_pvc, old_obj=bound_pvc, namespace_obj=spg_ns, username="system:kube-controller-manager",
            ),
            "A9 MUST deny bound -> empty volumeName on UPDATE",
        )
        cleared_omitted_pvc = copy.deepcopy(bound_pvc)
        cleared_omitted_pvc["spec"].pop("volumeName")
        self.assertTrue(
            evaluate_admission(
                a9_policies, a9_bindings, resource="persistentvolumeclaims", operation="UPDATE",
                obj=cleared_omitted_pvc, old_obj=bound_pvc, namespace_obj=spg_ns, username="system:kube-controller-manager",
            ),
            "A9 MUST deny bound -> omitted volumeName on UPDATE",
        )
        # Denied: mutating storageClassName on UPDATE (including absent <-> "")
        sc_mut_pvc = copy.deepcopy(bound_pvc)
        sc_mut_pvc["spec"]["storageClassName"] = "other-sc"
        self.assertTrue(
            evaluate_admission(
                a9_policies, a9_bindings, resource="persistentvolumeclaims", operation="UPDATE",
                obj=sc_mut_pvc, old_obj=bound_pvc, namespace_obj=spg_ns, username="system:kube-controller-manager",
            ),
        )
        absent_sc_pvc = copy.deepcopy(unbound_pvc)
        absent_sc_pvc["spec"].pop("storageClassName")
        empty_sc_pvc = copy.deepcopy(absent_sc_pvc)
        empty_sc_pvc["spec"]["storageClassName"] = ""
        self.assertTrue(
            evaluate_admission(
                a9_policies, a9_bindings, resource="persistentvolumeclaims", operation="UPDATE",
                obj=empty_sc_pvc, old_obj=absent_sc_pvc, namespace_obj=spg_ns, username="system:kube-controller-manager",
            ),
            "A9 MUST NOT conflate absent storageClassName with empty string on UPDATE",
        )
        self.assertTrue(
            evaluate_admission(
                a9_policies, a9_bindings, resource="persistentvolumeclaims", operation="UPDATE",
                obj=absent_sc_pvc, old_obj=empty_sc_pvc, namespace_obj=spg_ns, username="system:kube-controller-manager",
            ),
            "A9 MUST NOT conflate empty string storageClassName with absent on UPDATE",
        )
        # Denied: second ordinal PVC name `data-schema-pg-db-1`
        pvc_ord1 = copy.deepcopy(unbound_pvc)
        pvc_ord1["metadata"]["name"] = "data-schema-pg-db-1"
        self.assertTrue(
            evaluate_admission(a9_policies, a9_bindings, resource="persistentvolumeclaims", operation="CREATE", obj=pvc_ord1, namespace_obj=spg_ns),
        )

        # M3: namespaces/status and namespaces/finalize MUST block label stripping / kind mutation.
        mut_kind_ns = copy.deepcopy(spg_ns)
        mut_kind_ns["metadata"]["labels"][f"{prefix}/adapter-kind"] = "gateway"
        stripped_ns = copy.deepcopy(spg_ns)
        stripped_ns["metadata"]["labels"].pop(f"{prefix}/adapter")
        for subres in ("namespaces/status", "namespaces/finalize"):
            self.assertTrue(
                evaluate_admission(a9_policies, a9_bindings, resource=subres, operation="UPDATE", obj=mut_kind_ns, old_obj=spg_ns),
                f"A9 MUST deny adapter-kind mutation on {subres}",
            )
            self.assertTrue(
                evaluate_admission(a9_policies, a9_bindings, resource=subres, operation="UPDATE", obj=stripped_ns, old_obj=spg_ns),
                f"A9 MUST deny adapter label strip on {subres}",
            )
            # Benignant status/finalizer update preserving labels is admitted.
            self.assertEqual(
                evaluate_admission(a9_policies, a9_bindings, resource=subres, operation="UPDATE", obj=spg_ns, old_obj=spg_ns),
                [],
            )

    def test_internal_gateway_budget_policy_vap_enforces_kernel_spiffe_and_blocks_bypasses(self) -> None:
        cfg = copy.deepcopy(self.nordwerk_doc)
        cfg["installation"]["budgets"] = {"required": True}
        cfg["installation"]["core"]["gateway"]["internalGatewayName"] = "model-gateway-internal"
        cfg["installation"]["core"]["gateway"]["internalPort"] = 9443
        cfg["installation"]["core"]["gateway"]["internalMaxRequestBytes"] = 8388608
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as fh:
            yaml.safe_dump(cfg, fh, sort_keys=False)
            tmp_path = Path(fh.name)
        try:
            docs = render_chart(tmp_path, release_name="nw-internal-budget-vap")
        finally:
            tmp_path.unlink(missing_ok=True)

        policies, bindings = split_policies_and_bindings(docs)
        vap_name = "workspace-admission-gateway-budget-policies"
        vap = policies[vap_name]
        self.assertEqual(list(self.vap_validator.iter_errors(vap)), [])
        for cond in vap["spec"].get("matchConditions", []):
            parse_cel(cond["expression"])
        for var in vap["spec"].get("variables", []):
            parse_cel(var["expression"])
        for val in vap["spec"]["validations"]:
            parse_cel(val["expression"])

        inst = cfg["installation"]
        gw_ns_name = inst["core"]["gateway"]["service"].split("/")[0]
        kernel_spiffe = inst["core"]["kernelSpiffeId"]
        ctrl_user = f"system:serviceaccount:{inst['controller']['namespace']}:{inst['controller']['serviceAccount']}"
        ns_gw = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": gw_ns_name, "labels": {}}}
        stream = "lagerplanung"
        kernel_expr = f"has(source.spiffeId) && source.spiffeId == '{kernel_spiffe}'"

        valid_internal_429 = {
            "apiVersion": "agentgateway.dev/v1alpha1",
            "kind": "AgentgatewayPolicy",
            "metadata": {
                "name": f"workspace-budget-internal-{stream}",
                "namespace": gw_ns_name,
                "labels": {
                    "app.kubernetes.io/managed-by": "workspace-controller",
                    "app.kubernetes.io/component": "budget-enforcement",
                },
            },
            "spec": {
                "targetRefs": [
                    {
                        "group": "gateway.networking.k8s.io",
                        "kind": "HTTPRoute",
                        "name": f"workspace-internal-{stream}-models",
                        "sectionName": "hosted-models",
                    },
                    {
                        "group": "gateway.networking.k8s.io",
                        "kind": "HTTPRoute",
                        "name": f"workspace-internal-{stream}-models",
                        "sectionName": "self-hosted-models",
                    },
                ],
                "traffic": {
                    "authorization": {"action": "Require", "policy": {"matchExpressions": [kernel_expr]}},
                    "directResponse": {
                        "status": 429,
                        "headers": [
                            {"name": "content-type", "value": "'application/json'"},
                            {"name": "x-agw-verified-stream", "value": f"'{stream}'"},
                        ],
                        "body": '{"error":"epic_budget_exceeded"}',
                    },
                },
            },
        }
        self.assertEqual(
            evaluate_admission(
                policies, bindings, resource="agentgatewaypolicies", operation="CREATE",
                obj=valid_internal_429, namespace_obj=ns_gw, username=ctrl_user, request_namespace=gw_ns_name,
            ),
            [],
        )
        # Bypass: internal budget policy using wrong route name or stream SPIFFE ID MUST be denied.
        wrong_route = copy.deepcopy(valid_internal_429)
        wrong_route["spec"]["targetRefs"][0]["name"] = f"workspace-stream-{stream}-models"
        self.assertIn(
            vap_name,
            [d[0] for d in evaluate_admission(
                policies, bindings, resource="agentgatewaypolicies", operation="CREATE",
                obj=wrong_route, namespace_obj=ns_gw, username=ctrl_user, request_namespace=gw_ns_name,
            )],
        )
        wrong_spiffe = copy.deepcopy(valid_internal_429)
        wrong_spiffe["spec"]["traffic"]["authorization"]["policy"]["matchExpressions"] = [
            f"has(source.spiffeId) && source.spiffeId == 'spiffe://{inst['core']['trustDomain']}/stream/{stream}'"
        ]
        self.assertIn(
            vap_name,
            [d[0] for d in evaluate_admission(
                policies, bindings, resource="agentgatewaypolicies", operation="CREATE",
                obj=wrong_spiffe, namespace_obj=ns_gw, username=ctrl_user, request_namespace=gw_ns_name,
            )],
        )

        # forged content-type header value on 429 directResponse MUST be denied!
        bad_ct = copy.deepcopy(valid_internal_429)
        bad_ct["spec"]["traffic"]["directResponse"]["headers"][0]["value"] = "'text/html'"
        self.assertIn(
            vap_name,
            [d[0] for d in evaluate_admission(
                policies, bindings, resource="agentgatewaypolicies", operation="CREATE",
                obj=bad_ct, namespace_obj=ns_gw, username=ctrl_user, request_namespace=gw_ns_name,
            )],
        )

        # Positive ProjectedTokenCap on internal route MUST preserve all 4 x-agw-verified-* response headers
        # reading gateway-owned metadata['agw_verified_*'], and bound requestsPerUnit to u32::MAX.
        rls = inst["core"]["gateway"]["tokenLimitService"]
        valid_internal_cap = {
            "apiVersion": "agentgateway.dev/v1alpha1",
            "kind": "AgentgatewayPolicy",
            "metadata": {
                "name": f"workspace-budget-internal-{stream}",
                "namespace": gw_ns_name,
                "labels": {
                    "app.kubernetes.io/managed-by": "workspace-controller",
                    "app.kubernetes.io/component": "budget-enforcement",
                },
            },
            "spec": {
                "targetRefs": [
                    {
                        "group": "gateway.networking.k8s.io",
                        "kind": "HTTPRoute",
                        "name": f"workspace-internal-{stream}-models",
                        "sectionName": "self-hosted-models",
                    },
                ],
                "traffic": {
                    "authorization": {"action": "Require", "policy": {"matchExpressions": [kernel_expr]}},
                    "transformation": {
                        "response": {
                            "set": [
                                {"name": "x-agw-verified-stream", "value": f"'{stream}'"},
                                {"name": "x-agw-verified-epic", "value": "'agw_verified_epic' in metadata ? metadata['agw_verified_epic'] : ''"},
                                {"name": "x-agw-verified-task", "value": "'agw_verified_task' in metadata ? metadata['agw_verified_task'] : ''"},
                                {"name": "x-agw-verified-data-class", "value": "'agw_verified_data_class' in metadata ? metadata['agw_verified_data_class'] : ''"},
                            ]
                        }
                    },
                    "rateLimit": {
                        "global": {
                            "domain": rls["domain"],
                            "failureMode": "FailClosed",
                            "backendRef": {"group": "", "kind": "Service", "name": rls["name"], "port": rls["port"]},
                            "descriptors": [
                                {
                                    "unit": "Tokens",
                                    "entries": [{"name": "stream", "expression": f"'{stream}'"}],
                                    "limitOverride": '{"unit":"day","requestsPerUnit":4294967295}',
                                },
                                {
                                    "unit": "Tokens",
                                    "entries": [{"name": "installation", "expression": "'all'"}],
                                    "limitOverride": f'{{"unit":"day","requestsPerUnit":{inst["modelTokensPerDay"]}}}',
                                },
                            ],
                        }
                    },
                },
            },
        }
        self.assertEqual(
            evaluate_admission(
                policies, bindings, resource="agentgatewaypolicies", operation="CREATE",
                obj=valid_internal_cap, namespace_obj=ns_gw, username=ctrl_user, request_namespace=gw_ns_name,
            ),
            [],
        )
        # requestsPerUnit > u32::MAX (4294967296, 9999999999) MUST be denied!
        for overflow_val in (4294967296, 9999999999):
            over_cap = copy.deepcopy(valid_internal_cap)
            over_cap["spec"]["traffic"]["rateLimit"]["global"]["descriptors"][0]["limitOverride"] = (
                f'{{"unit":"day","requestsPerUnit":{overflow_val}}}'
            )
            self.assertIn(
                vap_name,
                [d[0] for d in evaluate_admission(
                    policies, bindings, resource="agentgatewaypolicies", operation="CREATE",
                    obj=over_cap, namespace_obj=ns_gw, username=ctrl_user, request_namespace=gw_ns_name,
                )],
                f"expected u32 overflow {overflow_val} to be denied",
            )
        # Dropping epic/task/data-class echo headers on internal ProjectedTokenCap MUST be denied.
        dropped_echo = copy.deepcopy(valid_internal_cap)
        dropped_echo["spec"]["traffic"]["transformation"]["response"]["set"] = [
            {"name": "x-agw-verified-stream", "value": f"'{stream}'"},
        ]
        self.assertIn(
            vap_name,
            [d[0] for d in evaluate_admission(
                policies, bindings, resource="agentgatewaypolicies", operation="CREATE",
                obj=dropped_echo, namespace_obj=ns_gw, username=ctrl_user, request_namespace=gw_ns_name,
            )],
        )

    def test_scheduler_admission_vaps_enforce_namespace_pod_and_zero_service_isolation(self) -> None:
        cfg = copy.deepcopy(self.nordwerk_doc)
        inst = cfg["installation"]
        prefix = inst["labelPrefix"]
        reg = inst["registry"]["url"].rstrip("/")
        reg_hp = reg.removeprefix("oci://").removeprefix("https://")
        shared_k = next(iter(inst["pools"]["shared"]["nodeSelector"]))
        cp_k = next(iter(inst["pools"]["controlPlane"]["nodeSelector"]))
        core_sel = {shared_k: "core-system", cp_k: "core-system"}
        inst["core"]["adapters"] = {
            "adapterChart": f"oci://{reg_hp}/charts/adapter:0.1.0@sha256:" + "1" * 64,
            "spiffeHelperImage": f"{reg_hp}/spiffe-helper:0.10.2@sha256:" + "2" * 64,
            "podSecurityVersion": "v1.35",
            "declared": [{"name": "schema-pg-adapter", "port": 8443}],
            "nodeSelector": core_sel,
        }
        inst["core"]["schedulerRuntime"] = {
            "schedulerChart": f"oci://{reg_hp}/charts/scheduler:0.1.0@sha256:" + "3" * 64,
            "spiffeHelperImage": f"{reg_hp}/spiffe-helper:0.10.2@sha256:" + "2" * 64,
            "podSecurityVersion": "v1.35",
            "nodeSelector": core_sel,
        }
        inst["core"]["schedulers"] = [
            {
                "name": "schedule-ticker",
                "lifecycle": "active",
                "bindings": ["leistungsanfrage-bestand"],
                "startCapabilities": ["fristen-pruefen"],
                "adapters": [{"name": "schema-pg-adapter", "port": 8443}],
            }
        ]
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as fh:
            yaml.safe_dump(cfg, fh, sort_keys=False)
            tmp_path = Path(fh.name)
        try:
            docs = render_chart(tmp_path, release_name="nw-sched-vap")
        finally:
            tmp_path.unlink(missing_ok=True)

        policies, bindings = split_policies_and_bindings(docs)
        for vname in (
            "workspace-admission-scheduler-namespaces",
            "workspace-admission-scheduler-pods",
            "workspace-admission-scheduler-services",
        ):
            self.assertIn(vname, policies)
            self.assertIn(vname, bindings)
            self.assertEqual(list(self.vap_validator.iter_errors(policies[vname])), [])
            for cond in policies[vname]["spec"].get("matchConditions", []):
                parse_cel(cond["expression"])
            for var in policies[vname]["spec"].get("variables", []):
                parse_cel(var["expression"])
            for val in policies[vname]["spec"]["validations"]:
                parse_cel(val["expression"])

        sched_ns = {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "scheduler-schedule-ticker",
                "labels": {
                    f"{prefix}/scheduler": "schedule-ticker",
                    f"{prefix}/role": "scheduler",
                    "pod-security.kubernetes.io/enforce": "restricted",
                    "pod-security.kubernetes.io/enforce-version": "v1.35",
                },
            },
        }
        self.assertEqual(
            evaluate_admission(policies, bindings, resource="namespaces", operation="CREATE", obj=sched_ns, namespace_obj=sched_ns),
            [],
        )
        bad_ns = copy.deepcopy(sched_ns)
        bad_ns["metadata"]["labels"][f"{prefix}/stream"] = "evil"
        self.assertIn(
            "workspace-admission-scheduler-namespaces",
            [d[0] for d in evaluate_admission(policies, bindings, resource="namespaces", operation="CREATE", obj=bad_ns, namespace_obj=bad_ns)],
        )
        # Zero Services allowed in scheduler-* namespaces.
        svc = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "s", "namespace": "scheduler-schedule-ticker"}, "spec": {"type": "ClusterIP"}}
        self.assertIn(
            "workspace-admission-scheduler-services",
            [d[0] for d in evaluate_admission(policies, bindings, resource="services", operation="CREATE", obj=svc, namespace_obj=sched_ns)],
        )
        # Valid scheduler pod admitted; wrong priorityClassName or secret volume denied.
        valid_pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "scheduler-0",
                "namespace": "scheduler-schedule-ticker",
                "labels": {f"{prefix}/scheduler": "schedule-ticker", f"{prefix}/task": "betrieb"},
            },
            "spec": {
                "serviceAccountName": "scheduler",
                "automountServiceAccountToken": False,
                "enableServiceLinks": False,
                "priorityClassName": "workspace-scheduler",
                "nodeSelector": core_sel,
                "affinity": {
                    "nodeAffinity": {
                        "requiredDuringSchedulingIgnoredDuringExecution": {
                            "nodeSelectorTerms": [
                                {
                                    "matchExpressions": [
                                        {"key": f"{prefix}/pool", "operator": "DoesNotExist"},
                                    ]
                                }
                            ]
                        }
                    }
                },
                "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
                "initContainers": [
                    {
                        "name": "svid",
                        "image": f"{reg_hp}/spiffe-helper:0.10.2@sha256:" + "2" * 64,
                        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                        "volumeMounts": [{"name": "spiffe-workload-socket", "mountPath": "/spiffe-workload-api", "readOnly": True}],
                    }
                ],
                "containers": [
                    {
                        "name": "scheduler",
                        "image": f"{reg_hp}/schedule-ticker:1.0.0@sha256:" + "4" * 64,
                        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                    }
                ],
                "volumes": [
                    {"name": "spiffe-workload-socket", "csi": {"driver": "csi.spiffe.io", "readOnly": True}},
                    {"name": "cfg", "configMap": {"name": "scheduler-config"}},
                ],
            },
        }
        self.assertEqual(
            evaluate_admission(policies, bindings, resource="pods", operation="CREATE", obj=valid_pod, namespace_obj=sched_ns),
            [],
        )
        bad_pc = copy.deepcopy(valid_pod)
        bad_pc["spec"]["priorityClassName"] = "system-cluster-critical"
        self.assertIn(
            "workspace-admission-scheduler-pods",
            [d[0] for d in evaluate_admission(policies, bindings, resource="pods", operation="CREATE", obj=bad_pc, namespace_obj=sched_ns)],
        )
        bad_secret_vol = copy.deepcopy(valid_pod)
        bad_secret_vol["spec"]["volumes"].append({"name": "stolen", "secret": {"secretName": "x"}})
        self.assertIn(
            "workspace-admission-scheduler-pods",
            [d[0] for d in evaluate_admission(policies, bindings, resource="pods", operation="CREATE", obj=bad_secret_vol, namespace_obj=sched_ns)],
        )
        # Stripping mutable <prefix>/scheduler label on UPDATE (including
        # namespaces/status and namespaces/finalize) MUST be denied; unlabeled scheduler-*
        # namespaces MUST enforce scheduler-pods and scheduler-services via request.namespace
        # without dereferencing nil namespaceObject in matchConditions (and unrelated namespaces
        # like kube-system MUST pass unaffected!).
        stripped_ns = copy.deepcopy(sched_ns)
        del stripped_ns["metadata"]["labels"][f"{prefix}/scheduler"]
        for ns_res in ("namespaces", "namespaces/status", "namespaces/finalize"):
            self.assertIn(
                "workspace-admission-scheduler-namespaces",
                [d[0] for d in evaluate_admission(
                    policies, bindings, resource=ns_res, operation="UPDATE",
                    obj=stripped_ns, old_obj=sched_ns, namespace_obj=stripped_ns,
                )],
                f"expected label strip via {ns_res} to be denied",
            )
        unrelated_ns = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "kube-system", "labels": {}}}
        self.assertEqual(
            evaluate_admission(
                policies, bindings, resource="pods", operation="CREATE",
                obj={"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "coredns", "namespace": "kube-system"}, "spec": {}},
                namespace_obj=unrelated_ns,
            ),
            [],
        )
        unlabeled_sched_ns = {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": "scheduler-rogue", "labels": {}},
        }
        self.assertIn(
            "workspace-admission-scheduler-pods",
            [d[0] for d in evaluate_admission(
                policies, bindings, resource="pods", operation="CREATE",
                obj=valid_pod, namespace_obj=unlabeled_sched_ns,
            )],
        )
        self.assertIn(
            "workspace-admission-scheduler-services",
            [d[0] for d in evaluate_admission(
                policies, bindings, resource="services", operation="CREATE",
                obj=svc, namespace_obj=unlabeled_sched_ns,
            )],
        )

        # EKS cross-repo parity: {"eks.amazonaws.com/nodegroup": "system-ondemand"}
        # enforces required nodeAffinity DoesNotExist on <prefix>/pool + NotIn on uncontradicted
        # pool keys; a pod omitting that anti-affinity MUST be denied!
        eks_cfg = copy.deepcopy(cfg)
        eks_cfg["installation"]["core"]["schedulerRuntime"]["nodeSelector"] = {
            "eks.amazonaws.com/nodegroup": "system-ondemand",
        }
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as fh:
            yaml.safe_dump(eks_cfg, fh, sort_keys=False)
            eks_path = Path(fh.name)
        try:
            eks_docs = render_chart(eks_path, release_name="nw-sched-eks-vap")
        finally:
            eks_path.unlink(missing_ok=True)
        eks_pols, eks_binds = split_policies_and_bindings(eks_docs)
        for val in eks_pols["workspace-admission-scheduler-pods"]["spec"]["validations"]:
            parse_cel(val["expression"])
        eks_pod = copy.deepcopy(valid_pod)
        eks_pod["spec"]["nodeSelector"] = {"eks.amazonaws.com/nodegroup": "system-ondemand"}
        # Missing nodeAffinity MUST be denied!
        self.assertIn(
            "workspace-admission-scheduler-pods",
            [d[0] for d in evaluate_admission(eks_pols, eks_binds, resource="pods", operation="CREATE", obj=eks_pod, namespace_obj=sched_ns)],
        )
        # Adding required DoesNotExist + NotIn anti-affinity MUST be admitted!
        req_exprs: list[dict[str, Any]] = [{"key": f"{prefix}/pool", "operator": "DoesNotExist"}]
        for pkey, pval in (
            (shared_k, inst["pools"]["shared"]["nodeSelector"][shared_k]),
            (cp_k, inst["pools"]["controlPlane"]["nodeSelector"][cp_k]),
        ):
            if pkey != f"{prefix}/pool":
                existing = next((e for e in req_exprs if e["key"] == pkey), None)
                if existing is None:
                    req_exprs.append({"key": pkey, "operator": "NotIn", "values": [pval]})
                elif pval not in existing["values"]:
                    existing["values"].append(pval)
        eks_pod["spec"]["affinity"] = {
            "nodeAffinity": {
                "requiredDuringSchedulingIgnoredDuringExecution": {
                    "nodeSelectorTerms": [{"matchExpressions": req_exprs}]
                }
            }
        }
        self.assertEqual(
            evaluate_admission(eks_pols, eks_binds, resource="pods", operation="CREATE", obj=eks_pod, namespace_obj=sched_ns),
            [],
        )

        # Runtime wiring allowances & strict confinement in workspace-admission-scheduler-pods:
        # 1. ConfigMap-only projected volume (/etc/scheduler/{config.json,schedules.json}),
        #    optional DB CA ConfigMap volume, and SCHEDULER_PG_DSN via *-pg-db secretKeyRef
        #    (optional=false) MUST be admitted on standard containers!
        wired_pod = copy.deepcopy(valid_pod)
        wired_pod["spec"]["containers"][0]["env"] = [
            {"name": "SCHEDULER_NAME", "value": "schedule-ticker"},
            {"name": "SCHEDULER_CONFIG_FILE", "value": "/etc/scheduler/config.json"},
            {"name": "SCHEDULER_SCHEDULES_FILE", "value": "/etc/scheduler/schedules.json"},
            {"name": "SCHEDULER_SVID_DIR", "value": "/var/run/scheduler/svid"},
            {
                "name": "SCHEDULER_PG_DSN",
                "valueFrom": {
                    "secretKeyRef": {
                        "name": "schedule-ticker-pg-db",
                        "key": "dsn",
                        "optional": False,
                    }
                },
            },
            {"name": "PGSSLMODE", "value": "verify-full"},
            {"name": "PGSSLROOTCERT", "value": "/etc/scheduler-db-ca/ca.crt"},
        ]
        wired_pod["spec"]["containers"][0]["volumeMounts"] = [
            {"name": "scheduler-config", "mountPath": "/etc/scheduler", "readOnly": True},
            {"name": "scheduler-db-ca", "mountPath": "/etc/scheduler-db-ca", "readOnly": True},
        ]
        wired_pod["spec"]["volumes"] = [
            {"name": "spiffe-workload-socket", "csi": {"driver": "csi.spiffe.io", "readOnly": True}},
            {
                "name": "scheduler-config",
                "projected": {
                    "sources": [
                        {"configMap": {"name": "scheduler-config"}},
                        {
                            "configMap": {
                                "name": "ticker-schedules-bundle",
                                "items": [{"key": "schedules.json", "path": "schedules.json"}],
                            }
                        },
                    ]
                },
            },
            {"name": "scheduler-db-ca", "configMap": {"name": "ticker-pg-ca"}},
        ]
        self.assertEqual(
            evaluate_admission(policies, bindings, resource="pods", operation="CREATE", obj=wired_pod, namespace_obj=sched_ns),
            [],
        )

        # 2. Every bypass of SCHEDULER_PG_DSN confinement or projected-volume confinement MUST fail closed!
        for case_label, mutate in (
            ("plaintext-pg-dsn", lambda p: p["spec"]["containers"][0]["env"].__setitem__(4, {"name": "SCHEDULER_PG_DSN", "value": "postgres://u:p@h/db"})),
            ("configmap-pg-dsn", lambda p: p["spec"]["containers"][0]["env"].__setitem__(4, {"name": "SCHEDULER_PG_DSN", "valueFrom": {"configMapKeyRef": {"name": "cm", "key": "dsn"}}})),
            ("wrong-secret-suffix", lambda p: p["spec"]["containers"][0]["env"][4]["valueFrom"]["secretKeyRef"].__setitem__("name", "other-secret")),
            ("bare-pg-db-suffix", lambda p: p["spec"]["containers"][0]["env"][4]["valueFrom"]["secretKeyRef"].__setitem__("name", "-pg-db")),
            ("optional-secret-ref", lambda p: p["spec"]["containers"][0]["env"][4]["valueFrom"]["secretKeyRef"].__setitem__("optional", True)),
            ("other-env-secret-ref", lambda p: p["spec"]["containers"][0]["env"].append({"name": "OTHER_TOKEN", "valueFrom": {"secretKeyRef": {"name": "schedule-ticker-pg-db", "key": "dsn"}}})),
            ("init-secret-ref", lambda p: p["spec"]["initContainers"][0].__setitem__("env", [{"name": "SCHEDULER_PG_DSN", "valueFrom": {"secretKeyRef": {"name": "schedule-ticker-pg-db", "key": "dsn"}}}])),
            ("init-plaintext-pg-dsn", lambda p: p["spec"]["initContainers"][0].__setitem__("env", [{"name": "SCHEDULER_PG_DSN", "value": "postgres://u:p@h/db"}])),
            ("env-from-secret", lambda p: p["spec"]["containers"][0].__setitem__("envFrom", [{"secretRef": {"name": "schedule-ticker-pg-db"}}])),
            ("env-from-configmap", lambda p: p["spec"]["containers"][0].__setitem__("envFrom", [{"configMapRef": {"name": "rogue-cm"}}])),
            ("init-env-from-configmap", lambda p: p["spec"]["initContainers"][0].__setitem__("envFrom", [{"configMapRef": {"name": "rogue-cm"}}])),
            ("args-pg-dsn-eq", lambda p: p["spec"]["containers"][0].__setitem__("args", ["--pg-dsn=postgres://u:p@h/db"])),
            ("args-pg-dsn-split", lambda p: p["spec"]["containers"][0].__setitem__("args", ["--pg-dsn", "postgres://u:p@h/db"])),
            ("args-single-dash-pg-dsn", lambda p: p["spec"]["containers"][0].__setitem__("args", ["-pg-dsn=$(X)"])),
            ("command-pg-dsn", lambda p: p["spec"]["containers"][0].__setitem__("command", ["/bin/sh", "-c", "ticker --pg-dsn=postgres://u:p@h/db"])),
            ("init-args-pg-dsn", lambda p: p["spec"]["initContainers"][0].__setitem__("args", ["--pg-dsn=postgres://u:p@h/db"])),
            ("ephemeral-args-pg-dsn", lambda p: p["spec"].__setitem__("ephemeralContainers", [{
                "name": "dbg",
                "image": f"{reg_hp}/schedule-ticker:1.0.0@sha256:" + "4" * 64,
                "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                "args": ["--pg-dsn=postgres://u:p@h/db"],
            }])),
            ("image-pull-secrets", lambda p: p["spec"].__setitem__("imagePullSecrets", [{"name": "regcred"}])),
            ("projected-secret-source", lambda p: p["spec"]["volumes"][1]["projected"]["sources"].append({"secret": {"name": "schedule-ticker-pg-db"}})),
            ("projected-sa-token-source", lambda p: p["spec"]["volumes"][1]["projected"]["sources"].append({"serviceAccountToken": {"path": "tok"}})),
            ("projected-downward-api-source", lambda p: p["spec"]["volumes"][1]["projected"]["sources"].append({"downwardAPI": {"items": []}})),
            ("projected-trust-bundle-source", lambda p: p["spec"]["volumes"][1]["projected"]["sources"].append({"clusterTrustBundle": {"name": "b", "path": "b"}})),
            ("projected-empty-sources", lambda p: p["spec"]["volumes"][1]["projected"].__setitem__("sources", [])),
            ("ephemeral-pg-dsn", lambda p: p["spec"].__setitem__("ephemeralContainers", [{
                "name": "dbg",
                "image": f"{reg_hp}/schedule-ticker:1.0.0@sha256:" + "4" * 64,
                "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                "env": [{"name": "SCHEDULER_PG_DSN", "valueFrom": {"secretKeyRef": {"name": "schedule-ticker-pg-db", "key": "dsn"}}}],
            }])),
        ):
            with self.subTest(denied_scheduler_pod_case=case_label):
                bad_pod = copy.deepcopy(wired_pod)
                mutate(bad_pod)
                self.assertIn(
                    "workspace-admission-scheduler-pods",
                    [d[0] for d in evaluate_admission(policies, bindings, resource="pods", operation="CREATE", obj=bad_pod, namespace_obj=sched_ns)],
                    f"VAP unexpectedly admitted {case_label}",
                )


if __name__ == "__main__":
    unittest.main()
