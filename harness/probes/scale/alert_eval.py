#!/usr/bin/env python3
# Feature: WS10b
"""Operational ceiling alert validator and deterministic synthetic PromQL evaluator (SPEC.md §10.5, W42).

Parses rendered `charts/installation/templates/alerts.yaml` (`monitoring.coreos.com/v1`
`PrometheusRule`), verifies PromQL syntax and required metadata across all six host
scaling ceilings of `SPEC.md` §10.5 plus the `absent()` telemetry-signal guard, and
evaluates every alerting rule against product-faithful synthetic Prometheus time-series
to prove that each alarm fires when breached and stays silent when healthy.

shortcut: Uses a deterministic offline PromQL subset evaluator (without `rate()`/`increase()`
window-edge extrapolation) so CI has zero unapproved external binary dependencies; replace or pair
with pinned `promtool test rules` once Prometheus is admitted through the maintenance gate.
"""

from __future__ import annotations

import argparse
import copy
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re
import sys
from typing import Any, Callable

import yaml

# Exact mapping of all six SPEC.md §10.5 ceilings to required alert rule names.
REQUIRED_CEILINGS: dict[str, tuple[str, ...]] = {
    "ceiling-1-delivery-controller": (
        "WorkspaceDeliveryControllerMemoryHigh",
        "WorkspaceDeliverySyncLagHigh",
    ),
    "ceiling-2-host-apiserver-watch-latency": (
        "WorkspaceHostApiserverWatchLatencyHigh",
    ),
    "ceiling-3-control-plane-capacity-share": (
        "WorkspaceControlPlaneCapacityShareHigh",
    ),
    "ceiling-4-host-node-pod-ips": (
        "WorkspaceHostNodePodIpUtilizationHigh",
        "WorkspaceHostPodIpExhausted",
    ),
    "ceiling-5-own-node-pools": (
        "WorkspaceOwnNodePoolsCountHigh",
        "WorkspaceOwnNodePoolsUnderutilized",
    ),
    "ceiling-6-active-streams": (
        "WorkspaceActiveStreamsCeilingNear",
    ),
}

SIGNAL_HEALTH_CEILING_ID = "ceiling-0-telemetry-signal-health"
SIGNAL_HEALTH_ALERT_NAME = "WorkspaceHostCeilingMetricsAbsent"

REQUIRED_THRESHOLD_ALERT_NAMES: tuple[str, ...] = tuple(
    name for names in REQUIRED_CEILINGS.values() for name in names
)
REQUIRED_ALERT_NAMES: tuple[str, ...] = (SIGNAL_HEALTH_ALERT_NAME,) + REQUIRED_THRESHOLD_ALERT_NAMES

# Real product histogram bucket bounds (seconds)
ARGOCD_RECONCILE_BUCKETS: tuple[str, ...] = ("0.25", "0.5", "1", "2", "4", "8", "16", "+Inf")
APISERVER_LATENCY_BUCKETS: tuple[str, ...] = (
    "0.005",
    "0.025",
    "0.05",
    "0.1",
    "0.25",
    "0.5",
    "1",
    "2",
    "5",
    "10",
    "+Inf",
)

PROM_LABEL_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
PROM_DURATION_RE = re.compile(
    r"^(?:([0-9]+)y)?(?:([0-9]+)w)?(?:([0-9]+)d)?(?:([0-9]+)h)?(?:([0-9]+)m)?(?:([0-9]+)s)?(?:([0-9]+)ms)?$"
)
PROM_ALERT_NAME_RE = re.compile(r"^[A-Z][A-Za-z0-9_]+$")

_AGGREGATORS: frozenset[str] = frozenset({"sum", "min", "max", "avg", "count"})
_FUNCTIONS: frozenset[str] = frozenset({"rate", "increase", "histogram_quantile", "clamp_min", "clamp_max", "absent"})
_COMPARISON_OPS: frozenset[str] = frozenset({"==", "!=", "<=", ">=", "<", ">"})

_DURATION_MULTIPLIERS: tuple[tuple[int, float], ...] = (
    (1, 365 * 86400.0),
    (2, 7 * 86400.0),
    (3, 86400.0),
    (4, 3600.0),
    (5, 60.0),
    (6, 1.0),
    (7, 0.001),
)


class PromQLSyntaxError(ValueError):
    """Raised when a PromQL expression fails lexical or grammar validation."""


class PromQLEvalError(RuntimeError):
    """Raised when PromQL evaluation encounters a semantic error (e.g., many-to-many match)."""


def sanitize_prom_label_prefix(label_prefix: str) -> str:
    """Matches kube-state-metrics label sanitization: non-[a-zA-Z0-9_] -> '_'."""
    return re.sub(r"[^a-zA-Z0-9_]", "_", label_prefix)


def parse_prom_duration_seconds(raw: str) -> float:
    if not raw or not isinstance(raw, str):
        raise PromQLSyntaxError(f"invalid empty duration: {raw!r}")
    m = PROM_DURATION_RE.match(raw)
    if m is None or not any(m.groups()):
        raise PromQLSyntaxError(f"invalid Prometheus duration: {raw!r}")
    total = 0.0
    for group_idx, mult in _DURATION_MULTIPLIERS:
        val = m.group(group_idx)
        if val is not None:
            total += int(val) * mult
    if total <= 0:
        raise PromQLSyntaxError(f"duration must be positive: {raw!r}")
    return total


# ---------------------------------------------------------------------------
# Deterministic PromQL Lexer & Recursive-Descent Parser
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class _Tok:
    kind: str
    value: Any
    pos: int


_PROMQL_TOKEN_SPEC: tuple[tuple[str, str], ...] = (
    ("WS", r"[ \t\r\n]+"),
    ("OP2", r"==|!=|<=|>=|=~|!~"),
    ("OP1", r"[()\{\}\[\],+\-*/<>=]"),
    ("STR", r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''),
    ("NUM", r"(?:[0-9]+\.[0-9]+|[0-9]+)(?:[eE][+-]?[0-9]+)?"),
    ("IDENT", r"[a-zA-Z_:][a-zA-Z0-9_:]*"),
)
_PROMQL_TOKEN_RE = re.compile("|".join(f"(?P<{name}>{pat})" for name, pat in _PROMQL_TOKEN_SPEC))


def _tokenize_promql(expr: str) -> list[_Tok]:
    tokens: list[_Tok] = []
    pos = 0
    n = len(expr)
    while pos < n:
        if expr[pos] == "[":
            end = expr.find("]", pos + 1)
            if end == -1:
                raise PromQLSyntaxError(f"unterminated range selector '[' at pos {pos}")
            dur_str = expr[pos + 1 : end].strip()
            dur_sec = parse_prom_duration_seconds(dur_str)
            tokens.append(_Tok("RANGE", dur_sec, pos))
            pos = end + 1
            continue
        m = _PROMQL_TOKEN_RE.match(expr, pos)
        if m is None:
            raise PromQLSyntaxError(f"unexpected character at pos {pos}: {expr[pos : pos + 20]!r}")
        kind = m.lastgroup
        raw = m.group(0)
        if kind == "WS":
            pass
        elif kind == "STR":
            inner = raw[1:-1]
            unescaped = (
                inner.replace(r"\\", "\\")
                .replace(r"\"", '"')
                .replace(r"\'", "'")
                .replace(r"\n", "\n")
                .replace(r"\t", "\t")
            )
            tokens.append(_Tok("STR", unescaped, pos))
        elif kind == "NUM":
            tokens.append(_Tok("NUM", float(raw), pos))
        elif kind == "IDENT":
            tokens.append(_Tok("IDENT", raw, pos))
        else:
            tokens.append(_Tok(raw, raw, pos))
        pos = m.end()
    tokens.append(_Tok("EOF", None, n))
    return tokens


class _PromQLParser:
    def __init__(self, tokens: list[_Tok]) -> None:
        self.tokens = tokens
        self.idx = 0

    def peek(self, offset: int = 0) -> _Tok:
        target = self.idx + offset
        if target >= len(self.tokens):
            return self.tokens[-1]
        return self.tokens[target]

    def eat(self, expected_kind: str | None = None) -> _Tok:
        tok = self.tokens[self.idx]
        if expected_kind is not None and tok.kind != expected_kind:
            raise PromQLSyntaxError(
                f"expected {expected_kind!r}, got {tok.kind!r} ({tok.value!r}) at pos {tok.pos}"
            )
        self.idx += 1
        return tok

    def _is_kw(self, kw: str, offset: int = 0) -> bool:
        tok = self.peek(offset)
        return tok.kind == "IDENT" and tok.value.lower() == kw

    def parse(self) -> tuple[Any, ...]:
        node = self.parse_or()
        if self.peek().kind != "EOF":
            raise PromQLSyntaxError(f"unexpected trailing token {self.peek()!r}")
        return node

    def _parse_label_list(self) -> tuple[str, ...]:
        self.eat("(")
        labels: list[str] = []
        if self.peek().kind != ")":
            lbl = self.eat("IDENT").value
            if not PROM_LABEL_NAME_RE.match(lbl):
                raise PromQLSyntaxError(f"invalid label name {lbl!r}")
            labels.append(lbl)
            while self.peek().kind == ",":
                self.eat(",")
                if self.peek().kind == ")":
                    break
                lbl = self.eat("IDENT").value
                if not PROM_LABEL_NAME_RE.match(lbl):
                    raise PromQLSyntaxError(f"invalid label name {lbl!r}")
                labels.append(lbl)
        self.eat(")")
        return tuple(labels)

    def _parse_bin_modifiers(self) -> dict[str, Any]:
        mods: dict[str, Any] = {
            "bool": False,
            "match_mode": None,
            "match_labels": (),
            "group_mode": None,
            "group_labels": (),
        }
        if self._is_kw("bool"):
            self.eat("IDENT")
            mods["bool"] = True
        if self._is_kw("on") or self._is_kw("ignoring"):
            mods["match_mode"] = self.eat("IDENT").value.lower()
            mods["match_labels"] = self._parse_label_list()
        if self._is_kw("group_left") or self._is_kw("group_right"):
            mods["group_mode"] = self.eat("IDENT").value.lower()
            if self.peek().kind == "(":
                mods["group_labels"] = self._parse_label_list()
        return mods

    def parse_or(self) -> tuple[Any, ...]:
        node = self.parse_and_unless()
        while self._is_kw("or"):
            self.eat("IDENT")
            mods = self._parse_bin_modifiers()
            rhs = self.parse_and_unless()
            node = ("binop", "or", mods, node, rhs)
        return node

    def parse_and_unless(self) -> tuple[Any, ...]:
        node = self.parse_cmp()
        while self._is_kw("and") or self._is_kw("unless"):
            op = self.eat("IDENT").value.lower()
            mods = self._parse_bin_modifiers()
            rhs = self.parse_cmp()
            node = ("binop", op, mods, node, rhs)
        return node

    def parse_cmp(self) -> tuple[Any, ...]:
        node = self.parse_add()
        while self.peek().kind in _COMPARISON_OPS:
            op = self.eat().kind
            mods = self._parse_bin_modifiers()
            rhs = self.parse_add()
            node = ("binop", op, mods, node, rhs)
        return node

    def parse_add(self) -> tuple[Any, ...]:
        node = self.parse_mul()
        while self.peek().kind in {"+", "-"}:
            op = self.eat().kind
            mods = self._parse_bin_modifiers()
            rhs = self.parse_mul()
            node = ("binop", op, mods, node, rhs)
        return node

    def parse_mul(self) -> tuple[Any, ...]:
        node = self.parse_unary()
        while self.peek().kind in {"*", "/"}:
            op = self.eat().kind
            mods = self._parse_bin_modifiers()
            rhs = self.parse_unary()
            node = ("binop", op, mods, node, rhs)
        return node

    def parse_unary(self) -> tuple[Any, ...]:
        if self.peek().kind in {"+", "-"}:
            op = self.eat().kind
            return ("unary", op, self.parse_unary())
        return self.parse_primary()

    def _parse_matchers(self) -> tuple[tuple[str, str, str], ...]:
        self.eat("{")
        matchers: list[tuple[str, str, str]] = []
        if self.peek().kind != "}":
            while True:
                lbl = self.eat("IDENT").value
                if not PROM_LABEL_NAME_RE.match(lbl):
                    raise PromQLSyntaxError(f"invalid matcher label name {lbl!r}")
                op_tok = self.eat()
                if op_tok.kind not in {"=", "!=", "=~", "!~"}:
                    raise PromQLSyntaxError(f"invalid label matcher op {op_tok.kind!r}")
                val = self.eat("STR").value
                if op_tok.kind in {"=~", "!~"}:
                    try:
                        re.compile(f"^(?:{val})$")
                    except re.error as exc:
                        raise PromQLSyntaxError(f"invalid regex {val!r} in matcher: {exc}") from exc
                matchers.append((lbl, op_tok.kind, val))
                if self.peek().kind == ",":
                    self.eat(",")
                    if self.peek().kind == "}":
                        break
                else:
                    break
        self.eat("}")
        return tuple(matchers)

    def parse_primary(self) -> tuple[Any, ...]:
        tok = self.peek()
        if tok.kind == "NUM":
            self.eat("NUM")
            return ("num", tok.value)
        if tok.kind == "(":
            self.eat("(")
            inner = self.parse_or()
            self.eat(")")
            return inner
        if tok.kind == "{":
            matchers = self._parse_matchers()
            if self.peek().kind == "RANGE":
                dur = self.eat("RANGE").value
                return ("matrix", None, matchers, dur)
            return ("vector", None, matchers)
        if tok.kind == "IDENT":
            ident = tok.value
            ident_lower = ident.lower()
            if ident_lower in _AGGREGATORS and (
                self.peek(1).kind == "("
                or self._is_kw("by", 1)
                or self._is_kw("without", 1)
            ):
                self.eat("IDENT")
                mode: str | None = None
                labels: tuple[str, ...] = ()
                if self._is_kw("by") or self._is_kw("without"):
                    mode = self.eat("IDENT").value.lower()
                    labels = self._parse_label_list()
                self.eat("(")
                arg = self.parse_or()
                self.eat(")")
                if mode is None and (self._is_kw("by") or self._is_kw("without")):
                    mode = self.eat("IDENT").value.lower()
                    labels = self._parse_label_list()
                return ("aggr", ident_lower, mode, labels, arg)

            if self.peek(1).kind == "(":
                fn_name = self.eat("IDENT").value
                if fn_name not in _FUNCTIONS:
                    raise PromQLSyntaxError(f"unsupported or unknown PromQL function {fn_name!r}")
                self.eat("(")
                args: list[tuple[Any, ...]] = []
                if self.peek().kind != ")":
                    args.append(self.parse_or())
                    while self.peek().kind == ",":
                        self.eat(",")
                        args.append(self.parse_or())
                self.eat(")")
                return ("call", fn_name, tuple(args))

            metric_name = self.eat("IDENT").value
            matchers = self._parse_matchers() if self.peek().kind == "{" else ()
            if self.peek().kind == "RANGE":
                dur = self.eat("RANGE").value
                return ("matrix", metric_name, matchers, dur)
            return ("vector", metric_name, matchers)

        raise PromQLSyntaxError(f"unexpected token {tok!r}")


def parse_promql(expr: str) -> tuple[Any, ...]:
    """Parses a PromQL expression into a validated AST."""
    if not isinstance(expr, str) or not expr.strip():
        raise PromQLSyntaxError("PromQL expression must be a non-empty string")
    return _PromQLParser(_tokenize_promql(expr)).parse()


def extract_top_level_threshold(ast: tuple[Any, ...]) -> tuple[str, float] | None:
    """Returns `(comparator, threshold)` when the AST root is a comparison against a numeric literal."""
    if ast[0] != "binop" or ast[1] not in _COMPARISON_OPS:
        return None
    op, _mods, lhs, rhs = ast[1], ast[2], ast[3], ast[4]
    if rhs[0] == "num":
        return op, float(rhs[1])
    if lhs[0] == "num":
        flipped = {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "==", "!=": "!="}[op]
        return flipped, float(lhs[1])
    return None


def strip_top_level_threshold(expr: str) -> tuple[str, str, float]:
    """Strips the outer comparison `OP THRESHOLD` from an alert PromQL expression.

    Returns `(metric_expr, comparator, threshold)` so the load-ceiling harness can derive
    its live measurement PromQL queries directly from the rendered PrometheusRule (M8).
    """
    ast = parse_promql(expr)
    top = extract_top_level_threshold(ast)
    if top is None:
        raise PromQLSyntaxError(f"expression has no top-level numeric threshold: {expr!r}")
    op, threshold = top
    # Find the top-level comparison operator outside parentheses/braces/quotes.
    depth = 0
    in_quote: str | None = None
    escaped = False
    i = 0
    n = len(expr)
    split_pos: int | None = None
    while i < n:
        ch = expr[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if in_quote is not None:
            if ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in {'"', "'"}:
            in_quote = ch
        elif ch in "({[":
            depth += 1
        elif ch in ")}]":
            depth -= 1
        elif depth == 0 and expr.startswith(op, i):
            # Ensure we don't match `=` inside `==` or `>` inside `>=`
            next_ch = expr[i + len(op) : i + len(op) + 1]
            prev_ch = expr[i - 1 : i] if i > 0 else ""
            if len(op) == 2 or (next_ch not in {"=", "~"} and prev_ch not in {"=", "!", "<", ">"}):
                split_pos = i
        i += 1
    if split_pos is None:
        raise PromQLSyntaxError(f"unable to locate top-level operator {op!r} in {expr!r}")
    metric_expr = expr[:split_pos].strip()
    parse_promql(metric_expr)
    return metric_expr, op, threshold


# ---------------------------------------------------------------------------
# Deterministic Synthetic Time-Series PromQL Evaluator
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Sample:
    labels: dict[str, str]
    value: float


@dataclass(frozen=True)
class TimeSeries:
    metric: str
    labels: dict[str, str]
    samples: tuple[tuple[float, float], ...]


def _labels_key(
    labels: dict[str, str],
    include: tuple[str, ...] | None = None,
    exclude: set[str] | None = None,
) -> tuple[tuple[str, str], ...]:
    if include is not None:
        return tuple(sorted((k, labels.get(k, "")) for k in include if k in labels))
    skip = exclude or set()
    return tuple(sorted((k, v) for k, v in labels.items() if k not in skip))


def _matches(series: TimeSeries, metric_name: str | None, matchers: tuple[tuple[str, str, str], ...]) -> bool:
    all_labels = {"__name__": series.metric, **series.labels}
    if metric_name is not None and series.metric != metric_name:
        return False
    for key, op, target in matchers:
        actual = all_labels.get(key, "")
        if op == "=":
            if actual != target:
                return False
        elif op == "!=":
            if actual == target:
                return False
        elif op == "=~":
            if re.match(f"^(?:{target})$", actual) is None:
                return False
        elif op == "!~":
            if re.match(f"^(?:{target})$", actual) is not None:
                return False
        else:
            raise PromQLEvalError(f"unknown matcher op {op!r}")
    return True


def _eval_compare(op: str, lhs: float, rhs: float) -> bool:
    if math.isnan(lhs) or math.isnan(rhs):
        return False
    if op == ">":
        return lhs > rhs
    if op == ">=":
        return lhs >= rhs
    if op == "<":
        return lhs < rhs
    if op == "<=":
        return lhs <= rhs
    if op == "==":
        return lhs == rhs
    if op == "!=":
        return lhs != rhs
    raise PromQLEvalError(f"unsupported comparison operator {op!r}")


def _eval_arith(op: str, lhs: float, rhs: float) -> float:
    if op == "+":
        return lhs + rhs
    if op == "-":
        return lhs - rhs
    if op == "*":
        return lhs * rhs
    if op == "/":
        if rhs == 0.0:
            return math.copysign(math.inf, lhs) if lhs != 0.0 else math.nan
        return lhs / rhs
    raise PromQLEvalError(f"unsupported arithmetic operator {op!r}")


def _iter_ast_nodes(node: tuple[Any, ...]) -> list[tuple[Any, ...]]:
    """Returns every AST node in pre-order for semantic rule inspection."""
    nodes: list[tuple[Any, ...]] = [node]
    kind = node[0]
    if kind == "unary":
        nodes.extend(_iter_ast_nodes(node[2]))
    elif kind == "call":
        for arg in node[2]:
            nodes.extend(_iter_ast_nodes(arg))
    elif kind == "aggr":
        nodes.extend(_iter_ast_nodes(node[4]))
    elif kind == "binop":
        nodes.extend(_iter_ast_nodes(node[3]))
        nodes.extend(_iter_ast_nodes(node[4]))
    return nodes


def _selector_metric_name(node: tuple[Any, ...]) -> str | None:
    if node[0] not in {"vector", "matrix"}:
        return None
    if node[1] is not None:
        return str(node[1])
    for key, op, val in node[2]:
        if key == "__name__" and op == "=":
            return str(val)
    return None


def _selector_has_nonempty_node_matcher(node: tuple[Any, ...]) -> bool:
    if node[0] not in {"vector", "matrix"}:
        return False
    return any(key == "node" and op == "!=" and val == "" for key, op, val in node[2])


def _counter_increase(ordered: list[tuple[float, float]]) -> float:
    """Computes total counter increase across ordered samples, accounting for counter resets."""
    if any(curr[0] <= prev[0] for prev, curr in zip(ordered, ordered[1:])):
        raise PromQLEvalError("duplicate timestamps in range vector")
    inc = 0.0
    for prev, curr in zip(ordered, ordered[1:]):
        if math.isnan(prev[1]) or math.isnan(curr[1]):
            return math.nan
        if curr[1] >= prev[1]:
            inc += curr[1] - prev[1]
        else:
            inc += curr[1]
    return inc


def _eval_rate(range_series: list[tuple[dict[str, str], list[tuple[float, float]]]]) -> list[Sample]:
    out: list[Sample] = []
    for labels, pts in range_series:
        ordered = sorted(pts, key=lambda p: p[0])
        if len(ordered) < 2:
            continue
        inc = _counter_increase(ordered)
        dt = ordered[-1][0] - ordered[0][0]
        if dt <= 0:
            continue
        out.append(Sample(labels={k: v for k, v in labels.items() if k != "__name__"}, value=inc / dt))
    return out


def _eval_increase(range_series: list[tuple[dict[str, str], list[tuple[float, float]]]]) -> list[Sample]:
    out: list[Sample] = []
    for labels, pts in range_series:
        ordered = sorted(pts, key=lambda p: p[0])
        if len(ordered) < 2:
            continue
        inc = _counter_increase(ordered)
        dt = ordered[-1][0] - ordered[0][0]
        if dt <= 0:
            continue
        out.append(Sample(labels={k: v for k, v in labels.items() if k != "__name__"}, value=inc))
    return out


def _eval_histogram_quantile(phi: float, vec: list[Sample]) -> list[Sample]:
    grouped: dict[tuple[tuple[str, str], ...], list[tuple[float, float]]] = {}
    label_maps: dict[tuple[tuple[str, str], ...], dict[str, str]] = {}
    for sample in vec:
        if "le" not in sample.labels:
            continue
        le_raw = sample.labels["le"]
        le_val = math.inf if le_raw == "+Inf" else float(le_raw)
        base_labels = {k: v for k, v in sample.labels.items() if k not in {"le", "__name__"}}
        key = tuple(sorted(base_labels.items()))
        grouped.setdefault(key, []).append((le_val, sample.value))
        label_maps[key] = base_labels

    results: list[Sample] = []
    for key, buckets in grouped.items():
        buckets.sort(key=lambda b: b[0])
        if not buckets or not math.isinf(buckets[-1][0]):
            results.append(Sample(labels=label_maps[key], value=math.nan))
            continue
        total = buckets[-1][1]
        if total <= 0 or math.isnan(total):
            results.append(Sample(labels=label_maps[key], value=math.nan))
            continue
        if phi < 0:
            results.append(Sample(labels=label_maps[key], value=-math.inf))
            continue
        if phi > 1:
            results.append(Sample(labels=label_maps[key], value=math.inf))
            continue

        finite = [(le, val) for le, val in buckets if not math.isinf(le)]
        if not finite:
            results.append(Sample(labels=label_maps[key], value=math.nan))
            continue

        rank = phi * total
        prev_le = 0.0
        prev_count = 0.0
        est = finite[-1][0]
        for le_bound, count in finite:
            if count >= rank:
                bucket_count = count - prev_count
                if bucket_count <= 0:
                    est = le_bound
                else:
                    est = prev_le + (le_bound - prev_le) * ((rank - prev_count) / bucket_count)
                break
            prev_le = le_bound
            prev_count = count
        results.append(Sample(labels=label_maps[key], value=est))
    return results


def _absent_labels_from_ast(arg_ast: tuple[Any, ...]) -> dict[str, str]:
    """Mirrors Prometheus absent(): copies exact `=` label matchers from a vector selector."""
    if arg_ast[0] != "vector":
        return {}
    matchers = arg_ast[2]
    out: dict[str, str] = {}
    for key, op, val in matchers:
        if op == "=" and key != "__name__":
            out[key] = val
    return out


def _match_key_for_sample(sample: Sample, mods: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    mode = mods["match_mode"]
    match_labels: tuple[str, ...] = mods["match_labels"]
    if mode == "on":
        return tuple(sorted((k, sample.labels.get(k, "")) for k in match_labels))
    if mode == "ignoring":
        skip = set(match_labels) | {"__name__"}
        return _labels_key(sample.labels, exclude=skip)
    return _labels_key(sample.labels, exclude={"__name__"})


def evaluate_promql(
    expr_or_ast: str | tuple[Any, ...],
    dataset: list[TimeSeries],
    *,
    eval_time: float = 1000.0,
) -> list[Sample]:
    """Evaluates a PromQL expression against a synthetic time-series dataset at `eval_time`."""
    ast = parse_promql(expr_or_ast) if isinstance(expr_or_ast, str) else expr_or_ast
    val = _eval_node(ast, dataset, eval_time)
    if isinstance(val, (int, float)):
        return [Sample(labels={}, value=float(val))]
    if isinstance(val, list):
        return val
    raise PromQLEvalError(f"expression did not evaluate to a scalar or instant vector: {type(val)}")


def _eval_node(node: tuple[Any, ...], dataset: list[TimeSeries], eval_time: float) -> Any:
    kind = node[0]
    if kind == "num":
        return float(node[1])
    if kind == "unary":
        op, inner = node[1], _eval_node(node[2], dataset, eval_time)
        sign = -1.0 if op == "-" else 1.0
        if isinstance(inner, float):
            return sign * inner
        if isinstance(inner, list):
            return [Sample(labels=dict(s.labels), value=sign * s.value) for s in inner]
        raise PromQLEvalError(f"unary {op} unsupported on {type(inner)}")
    if kind == "vector":
        metric_name, matchers = node[1], node[2]
        out: list[Sample] = []
        for ts in dataset:
            if not _matches(ts, metric_name, matchers):
                continue
            eligible = [pt for pt in ts.samples if pt[0] <= eval_time]
            if not eligible:
                continue
            latest = max(eligible, key=lambda pt: pt[0])
            labels = {"__name__": ts.metric, **ts.labels}
            out.append(Sample(labels=labels, value=float(latest[1])))
        return out
    if kind == "matrix":
        metric_name, matchers, dur_sec = node[1], node[2], node[3]
        window_start = eval_time - dur_sec
        out_range: list[tuple[dict[str, str], list[tuple[float, float]]]] = []
        for ts in dataset:
            if not _matches(ts, metric_name, matchers):
                continue
            # Matches Prometheus 3.x half-open range-selector semantics: (eval_time - range, eval_time].
            pts = [pt for pt in ts.samples if window_start < pt[0] <= eval_time]
            if pts:
                labels = {"__name__": ts.metric, **ts.labels}
                out_range.append((labels, pts))
        return ("range_result", out_range)
    if kind == "call":
        fn_name, args = node[1], node[2]
        if fn_name == "absent":
            if len(args) != 1:
                raise PromQLEvalError("absent() requires exactly 1 instant-vector argument")
            vec = _eval_node(args[0], dataset, eval_time)
            if not isinstance(vec, list):
                raise PromQLEvalError("absent() argument must evaluate to an instant vector")
            if vec:
                return []
            return [Sample(labels=_absent_labels_from_ast(args[0]), value=1.0)]
        if fn_name in {"rate", "increase"}:
            if len(args) != 1:
                raise PromQLEvalError(f"{fn_name}() requires exactly 1 range-vector argument")
            arg_val = _eval_node(args[0], dataset, eval_time)
            if not (isinstance(arg_val, tuple) and arg_val[0] == "range_result"):
                raise PromQLEvalError(f"{fn_name}() argument must be a range vector")
            return _eval_rate(arg_val[1]) if fn_name == "rate" else _eval_increase(arg_val[1])
        if fn_name == "histogram_quantile":
            if len(args) != 2:
                raise PromQLEvalError("histogram_quantile() requires 2 arguments")
            phi = _eval_node(args[0], dataset, eval_time)
            vec = _eval_node(args[1], dataset, eval_time)
            if not isinstance(phi, float) or not isinstance(vec, list):
                raise PromQLEvalError("histogram_quantile() requires (scalar, instant_vector)")
            return _eval_histogram_quantile(phi, vec)
        if fn_name in {"clamp_min", "clamp_max"}:
            if len(args) != 2:
                raise PromQLEvalError(f"{fn_name}() requires 2 arguments")
            vec = _eval_node(args[0], dataset, eval_time)
            bound = _eval_node(args[1], dataset, eval_time)
            if not isinstance(vec, list) or not isinstance(bound, float):
                raise PromQLEvalError(f"{fn_name}() requires (instant_vector, scalar)")
            fn = max if fn_name == "clamp_min" else min
            return [
                Sample(
                    labels={k: v for k, v in s.labels.items() if k != "__name__"},
                    value=s.value if math.isnan(s.value) else fn(s.value, bound),
                )
                for s in vec
            ]
        raise PromQLEvalError(f"unsupported function {fn_name!r}")
    if kind == "aggr":
        op, mode, group_labels, arg_ast = node[1], node[2], node[3], node[4]
        vec = _eval_node(arg_ast, dataset, eval_time)
        if not isinstance(vec, list):
            raise PromQLEvalError(f"{op}() requires an instant vector")
        if not vec:
            return []
        buckets: dict[tuple[tuple[str, str], ...], list[float]] = {}
        label_maps: dict[tuple[tuple[str, str], ...], dict[str, str]] = {}
        for sample in vec:
            clean = {k: v for k, v in sample.labels.items() if k != "__name__"}
            if mode == "by":
                out_lbls = {k: clean[k] for k in group_labels if k in clean}
            elif mode == "without":
                skip = set(group_labels)
                out_lbls = {k: v for k, v in clean.items() if k not in skip}
            else:
                out_lbls = {}
            key = tuple(sorted(out_lbls.items()))
            buckets.setdefault(key, []).append(sample.value)
            label_maps[key] = out_lbls
        out_samples: list[Sample] = []
        for key, vals in buckets.items():
            if op == "sum":
                agg = sum(vals)
            elif op == "min":
                agg = min(vals)
            elif op == "max":
                agg = max(vals)
            elif op == "avg":
                agg = sum(vals) / len(vals)
            elif op == "count":
                agg = float(len(vals))
            else:
                raise PromQLEvalError(f"unsupported aggregator {op!r}")
            out_samples.append(Sample(labels=label_maps[key], value=agg))
        return out_samples
    if kind == "binop":
        op, mods, lhs_ast, rhs_ast = node[1], node[2], node[3], node[4]
        lhs = _eval_node(lhs_ast, dataset, eval_time)
        rhs = _eval_node(rhs_ast, dataset, eval_time)
        return _eval_binop(op, mods, lhs, rhs)
    raise PromQLEvalError(f"unknown AST node {node!r}")


def _eval_binop(op: str, mods: dict[str, Any], lhs: Any, rhs: Any) -> Any:
    is_cmp = op in _COMPARISON_OPS
    bool_mod = bool(mods["bool"])

    if isinstance(lhs, float) and isinstance(rhs, float):
        if is_cmp:
            return 1.0 if _eval_compare(op, lhs, rhs) else 0.0
        return _eval_arith(op, lhs, rhs)

    if isinstance(lhs, list) and isinstance(rhs, float):
        out: list[Sample] = []
        for s in lhs:
            clean = {k: v for k, v in s.labels.items() if k != "__name__"}
            if is_cmp:
                matched = _eval_compare(op, s.value, rhs)
                if bool_mod:
                    out.append(Sample(labels=clean, value=1.0 if matched else 0.0))
                elif matched:
                    out.append(Sample(labels=clean, value=s.value))
            else:
                out.append(Sample(labels=clean, value=_eval_arith(op, s.value, rhs)))
        return out

    if isinstance(lhs, float) and isinstance(rhs, list):
        out = []
        for s in rhs:
            clean = {k: v for k, v in s.labels.items() if k != "__name__"}
            if is_cmp:
                matched = _eval_compare(op, lhs, s.value)
                if bool_mod:
                    out.append(Sample(labels=clean, value=1.0 if matched else 0.0))
                elif matched:
                    out.append(Sample(labels=clean, value=s.value))
            else:
                out.append(Sample(labels=clean, value=_eval_arith(op, lhs, s.value)))
        return out

    if not (isinstance(lhs, list) and isinstance(rhs, list)):
        raise PromQLEvalError(f"invalid operands for {op}: {type(lhs)} and {type(rhs)}")

    if op == "and":
        rhs_keys = {_match_key_for_sample(s, mods) for s in rhs}
        return [s for s in lhs if _match_key_for_sample(s, mods) in rhs_keys]
    if op == "unless":
        rhs_keys = {_match_key_for_sample(s, mods) for s in rhs}
        return [s for s in lhs if _match_key_for_sample(s, mods) not in rhs_keys]
    if op == "or":
        lhs_keys = {_match_key_for_sample(s, mods) for s in lhs}
        out = list(lhs)
        for s in rhs:
            if _match_key_for_sample(s, mods) not in lhs_keys:
                out.append(s)
        return out

    group_mode = mods["group_mode"]
    group_labels: tuple[str, ...] = mods["group_labels"]

    lhs_by_key: dict[tuple[tuple[str, str], ...], list[Sample]] = {}
    for s in lhs:
        lhs_by_key.setdefault(_match_key_for_sample(s, mods), []).append(s)
    rhs_by_key: dict[tuple[tuple[str, str], ...], list[Sample]] = {}
    for s in rhs:
        rhs_by_key.setdefault(_match_key_for_sample(s, mods), []).append(s)

    out = []
    for key, l_samples in lhs_by_key.items():
        r_samples = rhs_by_key.get(key)
        if not r_samples:
            continue
        if group_mode is None:
            if len(l_samples) > 1 or len(r_samples) > 1:
                raise PromQLEvalError(
                    f"many-to-many matching not allowed for {op} on key {key}: "
                    f"lhs={len(l_samples)}, rhs={len(r_samples)}"
                )
            pairs = [(l_samples[0], r_samples[0], False)]
        elif group_mode == "group_left":
            if len(r_samples) > 1:
                raise PromQLEvalError(
                    f"group_left requires unique right-hand series on key {key}, found {len(r_samples)}"
                )
            pairs = [(ls, r_samples[0], False) for ls in l_samples]
        elif group_mode == "group_right":
            if len(l_samples) > 1:
                raise PromQLEvalError(
                    f"group_right requires unique left-hand series on key {key}, found {len(l_samples)}"
                )
            pairs = [(l_samples[0], rs, True) for rs in r_samples]
        else:
            raise PromQLEvalError(f"unsupported group mode {group_mode!r}")

        for ls, rs, use_right_labels in pairs:
            base = dict(rs.labels if use_right_labels else ls.labels)
            base.pop("__name__", None)
            donor = ls.labels if use_right_labels else rs.labels
            for extra in group_labels:
                if extra in donor:
                    base[extra] = donor[extra]
            if is_cmp:
                matched = _eval_compare(op, ls.value, rs.value)
                if bool_mod:
                    out.append(Sample(labels=base, value=1.0 if matched else 0.0))
                elif matched:
                    out.append(Sample(labels=base, value=ls.value))
            else:
                out.append(Sample(labels=base, value=_eval_arith(op, ls.value, rs.value)))
    return out


# ---------------------------------------------------------------------------
# Structural & Metadata Validator + Seeded Firing Verification (W42)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class RuleEvalOutcome:
    alert: str
    ceiling_id: str
    threshold: float
    comparator: str
    healthy_fired: bool
    breach_fired: bool
    spurious_alerts_on_breach: tuple[str, ...]
    breach_samples: tuple[dict[str, Any], ...]
    passed: bool


@dataclass(frozen=True)
class AlertTransitionTick:
    eval_time: float
    eval_time_iso: str
    state: str  # "inactive" | "pending" | "firing"
    active_at: float | None
    active_at_iso: str | None
    value: float | None
    labels: dict[str, str]


@dataclass(frozen=True)
class ForWindowSimulationOutcome:
    alert: str
    ceiling_id: str
    for_duration: str
    for_seconds: float
    eval_interval_seconds: float
    steps_evaluated: int
    observed_states: tuple[str, ...]
    active_at_iso: str | None
    fired_at_iso: str | None
    elapsed_pending_to_firing_seconds: float | None
    active_at_preserved_across_firing: bool
    premature_firing_prevented: bool
    recovered_to_inactive: bool
    passed: bool


@dataclass(frozen=True)
class AlertEvalReport:
    installation_name: str
    telemetry_namespace: str
    delivery_namespace: str
    label_prefix: str
    rules_checked: int
    ceilings_covered: tuple[str, ...]
    violations: tuple[str, ...]
    per_rule_results: tuple[RuleEvalOutcome, ...]
    passed: bool
    for_window_results: tuple[ForWindowSimulationOutcome, ...] = ()


def _extract_rules(prom_rule_doc: dict[str, Any]) -> list[dict[str, Any]]:
    spec = prom_rule_doc.get("spec")
    if not isinstance(spec, dict):
        return []
    groups = spec.get("groups")
    if not isinstance(groups, list):
        return []
    rules: list[dict[str, Any]] = []
    for grp in groups:
        if isinstance(grp, dict) and isinstance(grp.get("rules"), list):
            for r in grp["rules"]:
                if isinstance(r, dict):
                    rules.append(r)
    return rules


def _delivery_pod_selector_prom_labels(installation: dict[str, Any]) -> dict[str, str]:
    sel = installation["delivery"]["podSelector"]
    return {
        f"label_{sanitize_prom_label_prefix(k)}": str(v)
        for k, v in sorted(sel.items())
    }


def validate_prometheus_rule(
    prom_rule_doc: dict[str, Any],
    installation: dict[str, Any],
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Validates PrometheusRule schema, installation scoping, PromQL syntax, signal guard, and all 6 ceilings."""
    violations: list[str] = []
    rules_by_name: dict[str, dict[str, Any]] = {}

    if prom_rule_doc.get("apiVersion") != "monitoring.coreos.com/v1":
        violations.append(
            f"PROMRULE_APIVERSION: expected 'monitoring.coreos.com/v1', found {prom_rule_doc.get('apiVersion')!r}"
        )
    if prom_rule_doc.get("kind") != "PrometheusRule":
        violations.append(f"PROMRULE_KIND: expected 'PrometheusRule', found {prom_rule_doc.get('kind')!r}")

    core = installation.get("core")
    if isinstance(core, dict):
        expected_tel_ns = str(core["telemetry"]["service"]).split("/", 1)[0]
    else:
        expected_tel_ns = str(installation["controller"]["namespace"])
    expected_del_ns = installation["delivery"]["namespace"]
    label_prefix = installation["labelPrefix"]
    prom_prefix = sanitize_prom_label_prefix(label_prefix)
    del_pod_labels = _delivery_pod_selector_prom_labels(installation)

    meta = prom_rule_doc.get("metadata", {})
    if not isinstance(meta, dict):
        violations.append("PROMRULE_METADATA: metadata must be a mapping")
        meta = {}
    if meta.get("namespace") != expected_tel_ns:
        violations.append(
            f"W7_TELEMETRY_NAMESPACE: expected {expected_tel_ns!r}, found {meta.get('namespace')!r}"
        )
    meta_labels = meta.get("labels", {})
    if not isinstance(meta_labels, dict):
        violations.append("PROMRULE_LABELS: metadata.labels must be a mapping")
        meta_labels = {}
    inst_lbl_key = f"{label_prefix}/installation"
    if meta_labels.get(inst_lbl_key) != installation["name"]:
        violations.append(
            f"PROMRULE_INSTALLATION_LABEL: expected {inst_lbl_key}={installation['name']!r}, "
            f"found {meta_labels.get(inst_lbl_key)!r}"
        )
    if meta_labels.get("app.kubernetes.io/part-of") != "workspace-layer":
        violations.append("PROMRULE_PART_OF: metadata.labels['app.kubernetes.io/part-of'] must be 'workspace-layer'")

    spec = prom_rule_doc.get("spec")
    if not isinstance(spec, dict) or not isinstance(spec.get("groups"), list) or not spec["groups"]:
        violations.append("PROMRULE_GROUPS_EMPTY: spec.groups must be a non-empty list")
        return rules_by_name, sorted(violations)

    raw_rules = _extract_rules(prom_rule_doc)
    if not raw_rules:
        violations.append("PROMRULE_RULES_EMPTY: spec.groups must contain at least one alerting rule")
        return rules_by_name, sorted(violations)

    allowed_ceiling_ids = set(REQUIRED_CEILINGS) | {SIGNAL_HEALTH_CEILING_ID}
    seen_ceilings: dict[str, set[str]] = {}
    for idx, rule in enumerate(raw_rules):
        alert_name = rule.get("alert")
        if not isinstance(alert_name, str) or not PROM_ALERT_NAME_RE.match(alert_name):
            violations.append(f"RULE_{idx}_NAME: invalid alert name {alert_name!r}")
            continue
        if alert_name in rules_by_name:
            violations.append(f"RULE_DUPLICATE: duplicate alert rule {alert_name!r}")
            continue
        rules_by_name[alert_name] = rule

        for_dur = rule.get("for")
        for_seconds: float | None = None
        if not isinstance(for_dur, str):
            violations.append(f"RULE_{alert_name}_FOR: missing string 'for' duration")
        else:
            try:
                for_seconds = parse_prom_duration_seconds(for_dur)
            except PromQLSyntaxError as exc:
                violations.append(f"RULE_{alert_name}_FOR: {exc}")

        labels = rule.get("labels")
        if not isinstance(labels, dict):
            violations.append(f"RULE_{alert_name}_LABELS: labels must be a mapping")
            labels = {}
        for lk, lv in labels.items():
            if not isinstance(lk, str) or not PROM_LABEL_NAME_RE.match(lk):
                violations.append(f"RULE_{alert_name}_LABEL_KEY: illegal Prometheus label name {lk!r}")
            if not isinstance(lv, str) or not lv:
                violations.append(f"RULE_{alert_name}_LABEL_VAL: label {lk!r} must be a non-empty string")
        ceiling_id = labels.get("ceiling_id")
        if ceiling_id not in allowed_ceiling_ids:
            violations.append(f"RULE_{alert_name}_CEILING_ID: unknown or missing ceiling_id {ceiling_id!r}")
        else:
            seen_ceilings.setdefault(ceiling_id, set()).add(alert_name)
        if labels.get("severity") not in {"warning", "critical"}:
            violations.append(f"RULE_{alert_name}_SEVERITY: unexpected severity {labels.get('severity')!r}")
        lbl_threshold = labels.get("threshold")
        if not isinstance(lbl_threshold, str):
            violations.append(f"RULE_{alert_name}_THRESHOLD_LABEL: missing labels.threshold")

        annotations = rule.get("annotations")
        if not isinstance(annotations, dict):
            violations.append(f"RULE_{alert_name}_ANNOTATIONS: annotations must be a mapping")
            annotations = {}
        for req_ann in ("summary", "description", "threshold", "threshold_status", "spec_ref"):
            val = annotations.get(req_ann)
            if not isinstance(val, str) or not val.strip():
                violations.append(f"RULE_{alert_name}_ANNOTATION_{req_ann.upper()}: missing required annotation")
        if isinstance(annotations.get("threshold_status"), str) and "Vorschlag" not in annotations["threshold_status"]:
            violations.append(
                f"RULE_{alert_name}_VORSCHLAG: unmeasured starting threshold must carry Vorschlag status"
            )

        expr = rule.get("expr")
        if not isinstance(expr, str) or not expr.strip():
            violations.append(f"RULE_{alert_name}_EXPR: missing PromQL expr")
            continue
        try:
            ast = parse_promql(expr)
        except PromQLSyntaxError as exc:
            violations.append(f"RULE_{alert_name}_PROMQL_SYNTAX: {exc}")
            continue

        top_cmp = extract_top_level_threshold(ast)
        if top_cmp is None:
            violations.append(
                f"RULE_{alert_name}_THRESHOLD_EXPR: PromQL expr must have a top-level numeric threshold comparison"
            )
        else:
            _cmp_op, expr_threshold = top_cmp
            for meta_src, meta_val in (
                ("labels.threshold", lbl_threshold),
                ("annotations.threshold", annotations.get("threshold")),
            ):
                if isinstance(meta_val, str):
                    try:
                        parsed_meta = float(meta_val)
                    except ValueError:
                        violations.append(f"RULE_{alert_name}_{meta_src}: non-numeric threshold {meta_val!r}")
                    else:
                        if not math.isclose(parsed_meta, expr_threshold, rel_tol=0.0, abs_tol=1e-9):
                            violations.append(
                                f"RULE_{alert_name}_THRESHOLD_MISMATCH: expr threshold {expr_threshold} "
                                f"!= {meta_src} {meta_val!r}"
                            )
            # B1 guard: Argo CD argocd_app_reconcile max finite bucket is 16s; threshold must be < 16s.
            if alert_name == "WorkspaceDeliverySyncLagHigh" and expr_threshold >= 16.0:
                violations.append(
                    f"B1_UNREACHABLE_ARGOCD_BUCKET: threshold {expr_threshold} >= 16s max finite bucket of argocd_app_reconcile"
                )

        # Ceiling 4 AST invariants: awscni_aws_api_error_count counts all EC2 API errors and must never be alerted on.
        ast_nodes = _iter_ast_nodes(ast)
        selectors = [n for n in ast_nodes if n[0] in {"vector", "matrix"}]
        for sel in selectors:
            mname = _selector_metric_name(sel)
            if mname == "awscni_aws_api_error_count" or any(
                k == "__name__" and "awscni_aws_api_error_count" in v for k, _op, v in sel[2]
            ):
                violations.append(
                    f"CEILING4_FORBIDDEN_ERROR_COUNTER_{alert_name}: awscni_aws_api_error_count must not appear in alert expr"
                )
        if alert_name == SIGNAL_HEALTH_ALERT_NAME:
            absent_awscni_metrics: set[str] = set()
            has_delivery_ns_absent = False
            has_stream_allowlist_absent = False
            expected_stream_label = f"label_{prom_prefix}_stream"
            expected_pool_label = f"label_{prom_prefix}_pool"
            expected_life_label = f"label_{prom_prefix}_lifecycle"
            for node in ast_nodes:
                if node[0] == "call" and node[1] == "absent" and len(node[2]) == 1:
                    arg = node[2][0]
                    mname = _selector_metric_name(arg)
                    if mname in {
                        "awscni_assigned_ip_addresses",
                        "awscni_ip_max",
                        "awscni_no_available_ip_addresses",
                    } and _selector_has_nonempty_node_matcher(arg):
                        absent_awscni_metrics.add(mname)
                    elif mname == "kube_namespace_labels" and arg[0] in {"vector", "matrix"}:
                        matchers = arg[2]
                        if any(k == "namespace" and op == "=" and v == expected_del_ns for k, op, v in matchers):
                            has_delivery_ns_absent = True
                        if (
                            any(k == "namespace" and op == "=~" and v == "stream-.*" for k, op, v in matchers)
                            and any(k == expected_stream_label and op == "!=" and v == "" for k, op, v in matchers)
                            and any(k == expected_pool_label and op == "!=" and v == "" for k, op, v in matchers)
                            and any(k == expected_life_label and op == "=~" for k, op, _v in matchers)
                        ):
                            has_stream_allowlist_absent = True
            for req_metric in (
                "awscni_assigned_ip_addresses",
                "awscni_ip_max",
                "awscni_no_available_ip_addresses",
            ):
                if req_metric not in absent_awscni_metrics:
                    violations.append(
                        f"CEILING4_SIGNAL_GUARD_MISSING: {SIGNAL_HEALTH_ALERT_NAME} must check absent({req_metric}{{node!=\"\"}})"
                    )
            if not has_delivery_ns_absent:
                violations.append(
                    f"SIGNAL_GUARD_DELIVERY_NS_MISSING: {SIGNAL_HEALTH_ALERT_NAME} must check "
                    f'absent(kube_namespace_labels{{namespace="{expected_del_ns}"}})'
                )
            if not has_stream_allowlist_absent:
                violations.append(
                    f"SIGNAL_GUARD_ALLOWLIST_EXPR_MISSING: {SIGNAL_HEALTH_ALERT_NAME} must guard "
                    f"stream-* ({expected_stream_label}, {expected_pool_label}, {expected_life_label}) allowlist"
                )
        if alert_name in REQUIRED_CEILINGS["ceiling-4-host-node-pod-ips"]:
            ann_text = " ".join(
                str(annotations.get(k, "")) for k in ("description", "runbook") if isinstance(annotations.get(k), str)
            )
            for diag_tok in (
                "awscni_aws_api_error_count",
                "InsufficientCidrBlocks",
                "InsufficientFreeAddressesInSubnet",
            ):
                if diag_tok not in ann_text:
                    violations.append(
                        f"CEILING4_DIAGNOSTIC_ANNOTATION_{alert_name}: annotations must reference {diag_tok}"
                    )
        if alert_name == "WorkspaceHostNodePodIpUtilizationHigh":
            util_metrics = {
                _selector_metric_name(sel)
                for sel in selectors
                if _selector_has_nonempty_node_matcher(sel)
            }
            for req_metric in ("awscni_assigned_ip_addresses", "awscni_ip_max"):
                if req_metric not in util_metrics:
                    violations.append(
                        f"CEILING4_UTIL_EXPR: WorkspaceHostNodePodIpUtilizationHigh must select {req_metric}{{node!=\"\"}}"
                    )
            has_clamp_min = any(n[0] == "call" and n[1] == "clamp_min" for n in ast_nodes)
            has_by_node = any(n[0] == "aggr" and n[2] == "by" and "node" in n[3] for n in ast_nodes)
            if not has_clamp_min:
                violations.append("CEILING4_UTIL_EXPR: WorkspaceHostNodePodIpUtilizationHigh must guard denominator with clamp_min()")
            if not has_by_node:
                violations.append("CEILING4_UTIL_EXPR: WorkspaceHostNodePodIpUtilizationHigh must aggregate by (node)")
        if alert_name == "WorkspaceHostPodIpExhausted":
            has_increase_awscni = any(
                n[0] == "call"
                and n[1] == "increase"
                and len(n[2]) == 1
                and n[2][0][0] == "matrix"
                and _selector_metric_name(n[2][0]) == "awscni_no_available_ip_addresses"
                and _selector_has_nonempty_node_matcher(n[2][0])
                for n in ast_nodes
            )
            has_by_node = any(n[0] == "aggr" and n[2] == "by" and "node" in n[3] for n in ast_nodes)
            if not has_increase_awscni:
                violations.append(
                    'CEILING4_EXHAUST_EXPR: WorkspaceHostPodIpExhausted must use increase(awscni_no_available_ip_addresses{node!=""}[...])'
                )
            if not has_by_node:
                violations.append("CEILING4_EXHAUST_EXPR: WorkspaceHostPodIpExhausted must aggregate by (node)")
            if labels.get("severity") != "critical":
                violations.append(
                    f"CEILING4_EXHAUST_SEVERITY: WorkspaceHostPodIpExhausted must have severity 'critical', found {labels.get('severity')!r}"
                )
            if for_seconds is not None and for_seconds > 120.0:
                violations.append(
                    f"CEILING4_EXHAUST_FOR: reactive WorkspaceHostPodIpExhausted must use a short 'for' window (<= 2m), found {for_dur!r}"
                )

        # Installation-parameter scoping checks (W7, M6, H2)
        if alert_name in REQUIRED_CEILINGS["ceiling-1-delivery-controller"] or alert_name == SIGNAL_HEALTH_ALERT_NAME:
            if f'namespace="{expected_del_ns}"' not in expr:
                violations.append(
                    f"W7_DELIVERY_SCOPE_{alert_name}: expr must filter on installation.delivery.namespace={expected_del_ns!r}"
                )
        if alert_name == "WorkspaceDeliveryControllerMemoryHigh":
            for pk, pv in del_pod_labels.items():
                if f'{pk}="{pv}"' not in expr:
                    violations.append(
                        f"M6_DELIVERY_POD_SELECTOR: expr must scope to delivery.podSelector ({pk}={pv!r})"
                    )
        if alert_name == "WorkspaceControlPlaneCapacityShareHigh":
            if 'priority_class="workspace-control-plane"' not in expr or 'namespace=~"stream-.*"' not in expr:
                violations.append(
                    "CEILING3_SCOPE: WorkspaceControlPlaneCapacityShareHigh must scope to stream-* and workspace-control-plane"
                )
        if alert_name in REQUIRED_CEILINGS["ceiling-5-own-node-pools"] + REQUIRED_CEILINGS["ceiling-6-active-streams"]:
            if f"label_{prom_prefix}_" not in expr:
                violations.append(
                    f"W7_LABEL_PREFIX_SCOPE_{alert_name}: expr must key labels to installation.labelPrefix ({prom_prefix})"
                )
        if alert_name == "WorkspaceOwnNodePoolsUnderutilized":
            if f'label_{prom_prefix}_pool!=""' not in expr or 'label_karpenter_sh_nodepool=~"workspace-own-.*"' not in expr:
                violations.append(
                    "H2_OWN_POOL_NODE_MATCH: WorkspaceOwnNodePoolsUnderutilized must match "
                    f"label_{prom_prefix}_pool and WS3b Karpenter NodePool workspace-own-*"
                )

    if SIGNAL_HEALTH_ALERT_NAME not in seen_ceilings.get(SIGNAL_HEALTH_CEILING_ID, set()):
        violations.append(
            f"W42_MISSING_SIGNAL_GUARD: missing absent-signal guard {SIGNAL_HEALTH_ALERT_NAME!r}"
        )

    for ceiling_id, expected_alerts in REQUIRED_CEILINGS.items():
        present = seen_ceilings.get(ceiling_id, set())
        for alert_name in expected_alerts:
            if alert_name not in present:
                violations.append(
                    f"W42_MISSING_ALERT: ceiling {ceiling_id!r} is missing required alert {alert_name!r}"
                )

    return rules_by_name, sorted(violations)


def _histogram_series(
    metric: str,
    base_labels: dict[str, str],
    bucket_counts: list[tuple[str, float]],
    *,
    t0: float = 730.0,
    t1: float = 1000.0,
) -> list[TimeSeries]:
    series: list[TimeSeries] = []
    for le, delta_count in bucket_counts:
        labels = {**base_labels, "le": le}
        series.append(TimeSeries(metric=metric, labels=labels, samples=((t0, 0.0), (t1, delta_count))))
    return series


def build_healthy_dataset(installation: dict[str, Any], *, eval_time: float = 1000.0) -> list[TimeSeries]:
    """Builds a product-faithful healthy-cluster Prometheus dataset parameterized from `installation`."""
    del_ns = installation["delivery"]["namespace"]
    del_pod_labels = _delivery_pod_selector_prom_labels(installation)
    prom_prefix = sanitize_prom_label_prefix(installation["labelPrefix"])
    lbl_stream = f"label_{prom_prefix}_stream"
    lbl_pool = f"label_{prom_prefix}_pool"
    lbl_life = f"label_{prom_prefix}_lifecycle"
    t0 = eval_time - 270.0

    ds: list[TimeSeries] = []

    # Ceiling 1a: delivery controller pod (60% of 1 GiB limit -> healthy) PLUS an unrelated
    # pod in delivery.namespace at 95% memory to prove delivery.podSelector scoping excludes it (M6).
    ds.append(
        TimeSeries(
            metric="kube_pod_labels",
            labels={"namespace": del_ns, "pod": "delivery-ctrl-0", **del_pod_labels},
            samples=((eval_time, 1.0),),
        )
    )
    ds.append(
        TimeSeries(
            metric="container_memory_working_set_bytes",
            labels={"namespace": del_ns, "pod": "delivery-ctrl-0", "container": "controller", "image": "mirror/delivery:1"},
            samples=((eval_time, 600_000_000.0),),
        )
    )
    ds.append(
        TimeSeries(
            metric="kube_pod_container_resource_limits",
            labels={"namespace": del_ns, "pod": "delivery-ctrl-0", "container": "controller", "resource": "memory"},
            samples=((eval_time, 1_000_000_000.0),),
        )
    )
    ds.append(
        TimeSeries(
            metric="kube_pod_labels",
            labels={"namespace": del_ns, "pod": "unrelated-redis-0", "label_app_kubernetes_io_name": "redis"},
            samples=((eval_time, 1.0),),
        )
    )
    ds.append(
        TimeSeries(
            metric="container_memory_working_set_bytes",
            labels={"namespace": del_ns, "pod": "unrelated-redis-0", "container": "redis", "image": "mirror/redis:1"},
            samples=((eval_time, 950_000_000.0),),
        )
    )
    ds.append(
        TimeSeries(
            metric="kube_pod_container_resource_limits",
            labels={"namespace": del_ns, "pod": "unrelated-redis-0", "container": "redis", "resource": "memory"},
            samples=((eval_time, 1_000_000_000.0),),
        )
    )

    # Ceiling 1b: Argo CD real buckets {0.25, 0.5, 1, 2, 4, 8, 16, +Inf} -> healthy p95 ~ 1.8s (<= 8s).
    ds.extend(
        _histogram_series(
            "argocd_app_reconcile_bucket",
            {"namespace": del_ns},
            [
                ("0.25", 20.0),
                ("0.5", 45.0),
                ("1", 80.0),
                ("2", 96.0),
                ("4", 99.0),
                ("8", 100.0),
                ("16", 100.0),
                ("+Inf", 100.0),
            ],
            t0=t0,
            t1=eval_time,
        )
    )

    # Ceiling 2: real kube-apiserver latency buckets -> healthy p99 ~ 0.098s (<= 0.5s).
    ds.extend(
        _histogram_series(
            "apiserver_watch_cache_read_wait_seconds_bucket",
            {"resource": "pods"},
            [
                ("0.005", 30.0),
                ("0.025", 65.0),
                ("0.05", 85.0),
                ("0.1", 99.5),
                ("0.25", 100.0),
                ("0.5", 100.0),
                ("1", 100.0),
                ("2", 100.0),
                ("5", 100.0),
                ("10", 100.0),
                ("+Inf", 100.0),
            ],
            t0=t0,
            t1=eval_time,
        )
    )

    # Host allocatable capacity: 4 shared/cp nodes (8 CPU, 16 GiB each = 32 CPU, 64 GiB) + 4 own nodes (4 CPU, 8 GiB each = 16 CPU, 32 GiB) -> 48 CPU, 96 GiB
    for idx in range(1, 5):
        node_name = f"host-node-{idx}"
        ds.append(TimeSeries("kube_node_status_allocatable", {"node": node_name, "resource": "cpu"}, ((eval_time, 8.0),)))
        ds.append(
            TimeSeries(
                "kube_node_status_allocatable",
                {"node": node_name, "resource": "memory"},
                ((eval_time, 16.0 * (1024**3)),),
            )
        )

    # kube-state-metrics exports kube_namespace_labels for system/delivery namespaces even at 0 Streams,
    # allowing WorkspaceHostCeilingMetricsAbsent to stay silent on healthy 0-Stream clusters while
    # still firing whenever kube-state-metrics stops exporting kube_namespace_labels.
    ds.append(
        TimeSeries(
            metric="kube_namespace_labels",
            labels={"namespace": del_ns},
            samples=((eval_time, 1.0),),
        )
    )

    # Ceiling 3 & 6: 6 active/draining Streams + 1 sleeping + 1 detached.
    active_streams = [
        ("alpha", "shared", "active"),
        ("beta", "shared", "draining"),
        ("own-01", "own", "active"),
        ("own-02", "own", "active"),
        ("own-03", "own", "active"),
        ("own-04", "own", "active"),
    ]
    inactive_streams = [
        ("gamma-sleep", "shared", "sleeping"),
        ("delta-detach", "own", "detached"),
    ]
    for s_name, s_pool, s_life in active_streams + inactive_streams:
        ns = f"stream-{s_name}"
        ds.append(
            TimeSeries(
                metric="kube_namespace_labels",
                labels={"namespace": ns, lbl_stream: s_name, lbl_pool: s_pool, lbl_life: s_life},
                samples=((eval_time, 1.0),),
            )
        )
        if s_life in {"active", "draining"}:
            cp_pod = f"vc-{s_name}-0"
            ds.append(
                TimeSeries(
                    "kube_pod_info",
                    {"namespace": ns, "pod": cp_pod, "node": "host-node-1", "priority_class": "workspace-control-plane"},
                    ((eval_time, 1.0),),
                )
            )
            ds.append(
                TimeSeries(
                    "kube_pod_container_resource_requests",
                    {"namespace": ns, "pod": cp_pod, "container": "vcluster", "resource": "cpu"},
                    ((eval_time, 0.5),),
                )
            )
            ds.append(
                TimeSeries(
                    "kube_pod_container_resource_requests",
                    {"namespace": ns, "pod": cp_pod, "container": "vcluster", "resource": "memory"},
                    ((eval_time, 1.0 * (1024**3)),),
                )
            )

    # Ceiling 4: native AWS VPC CNI (aws-node :61678/metrics, relabelled __meta_kubernetes_pod_node_name -> node).
    # Uses secondary-IP / MAX_ENI-capped ENI IP ceilings (awscni_ip_max=58 on host nodes, 29 on own nodes) —
    # under ENABLE_PREFIX_DELEGATION=true, awscni_ip_max exceeds kubelet maxPods and WorkspaceHostPodIpExhausted
    # is the active trigger (SPEC.md §10.5). Healthy per-node utilization <= 0.80 and zero exhaustion failures over 5m.
    for idx in range(1, 5):
        node_name = f"host-node-{idx}"
        ds.append(TimeSeries("awscni_ip_max", {"node": node_name}, ((eval_time, 58.0),)))
        ds.append(TimeSeries("awscni_assigned_ip_addresses", {"node": node_name}, ((eval_time, 23.0),)))
        ds.append(
            TimeSeries("awscni_no_available_ip_addresses", {"node": node_name}, ((t0, 0.0), (eval_time, 0.0)))
        )
    for idx in range(1, 5):
        node_name = f"own-node-{idx}"
        ds.append(TimeSeries("awscni_ip_max", {"node": node_name}, ((eval_time, 29.0),)))
        ds.append(TimeSeries("awscni_assigned_ip_addresses", {"node": node_name}, ((eval_time, 14.0),)))
        ds.append(
            TimeSeries("awscni_no_available_ip_addresses", {"node": node_name}, ((t0, 0.0), (eval_time, 0.0)))
        )

    # Ceiling 5b: 4 own-pool nodes carrying exact WS3b NodePool labels (workspace-own-<stream> + <prefix>/pool=<stream>)
    own_node_specs = [
        ("own-node-1", "own-01", 3.0, 6.0),  # 75% CPU & mem
        ("own-node-2", "own-02", 3.0, 6.0),  # 75% CPU & mem
        ("own-node-3", "own-03", 1.0, 6.4),  # 25% CPU, 80% mem -> max=80% (>= 50%)
        ("own-node-4", "own-04", 1.0, 2.0),  # 25% CPU & mem -> underutilized (1/4 = 0.25 <= 0.50)
    ]
    for node_name, s_name, req_cpu, req_mem_gib in own_node_specs:
        ns = f"stream-{s_name}"
        pod_name = f"workload-{s_name}-0"
        ds.append(
            TimeSeries(
                "kube_node_labels",
                {
                    "node": node_name,
                    lbl_pool: s_name,
                    lbl_stream: s_name,
                    "label_karpenter_sh_nodepool": f"workspace-own-{s_name}",
                },
                ((eval_time, 1.0),),
            )
        )
        ds.append(TimeSeries("kube_node_status_allocatable", {"node": node_name, "resource": "cpu"}, ((eval_time, 4.0),)))
        ds.append(
            TimeSeries(
                "kube_node_status_allocatable",
                {"node": node_name, "resource": "memory"},
                ((eval_time, 8.0 * (1024**3)),),
            )
        )
        ds.append(
            TimeSeries(
                "kube_pod_info",
                {"namespace": ns, "pod": pod_name, "node": node_name, "priority_class": "workspace-workload"},
                ((eval_time, 1.0),),
            )
        )
        ds.append(
            TimeSeries(
                "kube_pod_container_resource_requests",
                {"namespace": ns, "pod": pod_name, "container": "app", "resource": "cpu"},
                ((eval_time, req_cpu),),
            )
        )
        ds.append(
            TimeSeries(
                "kube_pod_container_resource_requests",
                {"namespace": ns, "pod": pod_name, "container": "app", "resource": "memory"},
                ((eval_time, req_mem_gib * (1024**3)),),
            )
        )

    return ds


def build_healthy_zero_stream_dataset(installation: dict[str, Any], *, eval_time: float = 1000.0) -> list[TimeSeries]:
    """Builds a healthy 0-Stream installation dataset (KSM exports delivery.namespace, zero stream-* series)."""
    return [
        ts
        for ts in build_healthy_dataset(installation, eval_time=eval_time)
        if not ts.labels.get("namespace", "").startswith("stream-")
        and not ts.labels.get("node", "").startswith("own-node-")
    ]


def build_breach_dataset(
    installation: dict[str, Any],
    target_alert: str,
    *,
    eval_time: float = 1000.0,
) -> list[TimeSeries]:
    """Mutates a healthy dataset so ONLY `target_alert` breaches its ceiling/guard."""
    ds = copy.deepcopy(build_healthy_dataset(installation, eval_time=eval_time))
    del_ns = installation["delivery"]["namespace"]
    prom_prefix = sanitize_prom_label_prefix(installation["labelPrefix"])
    lbl_stream = f"label_{prom_prefix}_stream"
    lbl_pool = f"label_{prom_prefix}_pool"
    lbl_life = f"label_{prom_prefix}_lifecycle"
    t0 = eval_time - 270.0

    if target_alert == SIGNAL_HEALTH_ALERT_NAME:
        # Simulate broken aws-node :61678/metrics scrape -> ONLY WorkspaceHostCeilingMetricsAbsent fires!
        return [ts for ts in ds if ts.metric != "awscni_assigned_ip_addresses"]

    if target_alert == "WorkspaceDeliveryControllerMemoryHigh":
        ds = [
            ts
            for ts in ds
            if not (ts.metric == "container_memory_working_set_bytes" and ts.labels.get("pod") == "delivery-ctrl-0")
        ]
        ds.append(
            TimeSeries(
                metric="container_memory_working_set_bytes",
                labels={"namespace": del_ns, "pod": "delivery-ctrl-0", "container": "controller", "image": "mirror/delivery:1"},
                samples=((eval_time, 880_000_000.0),),  # 88% > 80%
            )
        )
        return ds

    if target_alert == "WorkspaceDeliverySyncLagHigh":
        # Real Argo CD buckets {0.25..16, +Inf}: 15% of reconciles land in (8, 16] -> p95 ~ 13.33s (> 8s, <= 16s).
        ds = [ts for ts in ds if ts.metric != "argocd_app_reconcile_bucket"]
        ds.extend(
            _histogram_series(
                "argocd_app_reconcile_bucket",
                {"namespace": del_ns},
                [
                    ("0.25", 5.0),
                    ("0.5", 15.0),
                    ("1", 30.0),
                    ("2", 50.0),
                    ("4", 70.0),
                    ("8", 85.0),
                    ("16", 100.0),
                    ("+Inf", 100.0),
                ],
                t0=t0,
                t1=eval_time,
            )
        )
        return ds

    if target_alert == "WorkspaceHostApiserverWatchLatencyHigh":
        # Real kube-apiserver buckets: 5% land in (0.5, 1] -> p99 = 0.9s (> 0.5s).
        ds = [ts for ts in ds if ts.metric != "apiserver_watch_cache_read_wait_seconds_bucket"]
        ds.extend(
            _histogram_series(
                "apiserver_watch_cache_read_wait_seconds_bucket",
                {"resource": "pods"},
                [
                    ("0.005", 10.0),
                    ("0.025", 25.0),
                    ("0.05", 50.0),
                    ("0.1", 70.0),
                    ("0.25", 85.0),
                    ("0.5", 95.0),
                    ("1", 100.0),
                    ("2", 100.0),
                    ("5", 100.0),
                    ("10", 100.0),
                    ("+Inf", 100.0),
                ],
                t0=t0,
                t1=eval_time,
            )
        )
        return ds

    if target_alert == "WorkspaceControlPlaneCapacityShareHigh":
        ds = [
            ts
            for ts in ds
            if not (
                ts.metric == "kube_pod_container_resource_requests"
                and ts.labels.get("namespace") == "stream-alpha"
                and ts.labels.get("resource") == "cpu"
            )
        ]
        ds.append(
            TimeSeries(
                "kube_pod_container_resource_requests",
                {"namespace": "stream-alpha", "pod": "vc-alpha-0", "container": "vcluster", "resource": "cpu"},
                ((eval_time, 12.0),),
            )
        )
        return ds

    if target_alert == "WorkspaceHostNodePodIpUtilizationHigh":
        ds = [
            ts
            for ts in ds
            if not (ts.metric == "awscni_assigned_ip_addresses" and ts.labels.get("node") == "host-node-2")
        ]
        # 51 / 58 = 0.8793 > 0.80 on host-node-2 while awscni_no_available_ip_addresses stays 0.
        ds.append(TimeSeries("awscni_assigned_ip_addresses", {"node": "host-node-2"}, ((eval_time, 51.0),)))
        return ds

    if target_alert == "WorkspaceHostPodIpExhausted":
        ds = [
            ts
            for ts in ds
            if not (ts.metric == "awscni_no_available_ip_addresses" and ts.labels.get("node") == "host-node-3")
        ]
        # Models prefix-delegation /28 fragmentation: utilization stays 23/58 (39.7%) while pod IP assignment fails.
        ds.append(
            TimeSeries("awscni_no_available_ip_addresses", {"node": "host-node-3"}, ((t0, 0.0), (eval_time, 3.0)))
        )
        return ds

    if target_alert == "WorkspaceOwnNodePoolsCountHigh":
        for idx in range(5, 23):
            s_name = f"own-{idx:02d}"
            ds.append(
                TimeSeries(
                    metric="kube_namespace_labels",
                    labels={"namespace": f"stream-{s_name}", lbl_stream: s_name, lbl_pool: "own", lbl_life: "sleeping"},
                    samples=((eval_time, 1.0),),
                )
            )
        return ds

    if target_alert == "WorkspaceOwnNodePoolsUnderutilized":
        ds = [
            ts
            for ts in ds
            if not (
                ts.metric in {"kube_pod_container_resource_requests", "kube_pod_info"}
                and ts.labels.get("pod") in {"workload-own-01-0", "workload-own-02-0"}
            )
        ]
        ds.append(
            TimeSeries(
                "kube_pod_info",
                {"namespace": "stream-own-02", "pod": "workload-own-02-0", "node": "own-node-2", "priority_class": "workspace-workload"},
                ((eval_time, 1.0),),
            )
        )
        ds.append(
            TimeSeries(
                "kube_pod_container_resource_requests",
                {"namespace": "stream-own-02", "pod": "workload-own-02-0", "container": "app", "resource": "cpu"},
                ((eval_time, 0.8),),
            )
        )
        ds.append(
            TimeSeries(
                "kube_pod_container_resource_requests",
                {"namespace": "stream-own-02", "pod": "workload-own-02-0", "container": "app", "resource": "memory"},
                ((eval_time, 1.6 * (1024**3)),),
            )
        )
        return ds

    if target_alert == "WorkspaceActiveStreamsCeilingNear":
        # Add 15 active shared-pool Streams -> total active/draining = 6 + 15 = 21 (> 20).
        for idx in range(1, 16):
            s_name = f"shared-act-{idx:02d}"
            ds.append(
                TimeSeries(
                    metric="kube_namespace_labels",
                    labels={"namespace": f"stream-{s_name}", lbl_stream: s_name, lbl_pool: "shared", lbl_life: "active"},
                    samples=((eval_time, 1.0),),
                )
            )
        return ds

    raise ValueError(f"no synthetic breach generator defined for alert {target_alert!r}")


def _format_utc_iso(epoch_seconds: float) -> str:
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_group_interval_seconds(prom_rule_doc: dict[str, Any], default: float = 30.0) -> float:
    groups = prom_rule_doc.get("spec", {}).get("groups", [])
    for grp in groups:
        if isinstance(grp, dict) and isinstance(grp.get("interval"), str):
            try:
                return parse_prom_duration_seconds(grp["interval"])
            except PromQLSyntaxError:
                pass
    return default


class AlertRuleStateMachine:
    """Deterministic Prometheus alerting-rule `for`-window state machine with persisted `activeAt`."""

    def __init__(self, alert_name: str, ast: tuple[Any, ...], for_seconds: float) -> None:
        if for_seconds < 0:
            raise ValueError(f"for_seconds must be >= 0, got {for_seconds!r}")
        self.alert_name = alert_name
        self.ast = ast
        self.for_seconds = float(for_seconds)
        # Active alert instances keyed by canonical sorted label tuple -> {"active_at": float, "state": str, ...}
        self._active: dict[tuple[tuple[str, str], ...], dict[str, Any]] = {}

    def step(self, dataset: list[TimeSeries], eval_time: float) -> list[AlertTransitionTick]:
        """Evaluates the rule at `eval_time`, updating per-instance `pending`/`firing` states and `activeAt`."""
        matched = evaluate_promql(self.ast, dataset, eval_time=eval_time)
        seen_keys: set[tuple[tuple[str, str], ...]] = set()
        ticks: list[AlertTransitionTick] = []

        for sample in matched:
            clean_labels = {k: v for k, v in sample.labels.items() if k != "__name__"}
            key = tuple(sorted(clean_labels.items()))
            seen_keys.add(key)
            prev = self._active.get(key)
            if prev is None:
                active_at = float(eval_time)
                state = "firing" if self.for_seconds <= 0.0 else "pending"
                self._active[key] = {
                    "active_at": active_at,
                    "state": state,
                    "labels": clean_labels,
                }
            else:
                active_at = float(prev["active_at"])
                state = "firing" if (eval_time - active_at) >= self.for_seconds - 1e-9 else "pending"
                prev["state"] = state
            ticks.append(
                AlertTransitionTick(
                    eval_time=float(eval_time),
                    eval_time_iso=_format_utc_iso(eval_time),
                    state=state,
                    active_at=active_at,
                    active_at_iso=_format_utc_iso(active_at),
                    value=float(sample.value),
                    labels=clean_labels,
                )
            )

        # Resolve any previously active instances no longer matching on this tick (clears activeAt).
        for stale_key in list(self._active.keys()):
            if stale_key not in seen_keys:
                del self._active[stale_key]

        if not ticks:
            ticks.append(
                AlertTransitionTick(
                    eval_time=float(eval_time),
                    eval_time_iso=_format_utc_iso(eval_time),
                    state="inactive",
                    active_at=None,
                    active_at_iso=None,
                    value=None,
                    labels={},
                )
            )
        return ticks


def simulate_rule_for_window(
    rule: dict[str, Any],
    *,
    healthy_ds_fn: Callable[[float], list[TimeSeries]],
    breach_ds_fn: Callable[[float], list[TimeSeries]],
    start_time: float = 1_764_633_600.0,
    eval_interval_seconds: float = 30.0,
) -> ForWindowSimulationOutcome:
    """Deterministically proves sub-`for` non-firing and full `inactive -> pending -> firing -> inactive`."""
    alert_name = str(rule.get("alert", ""))
    ceiling_id = str((rule.get("labels") or {}).get("ceiling_id", ""))
    for_raw = str(rule.get("for", ""))
    for_sec = parse_prom_duration_seconds(for_raw)
    ast = parse_promql(str(rule["expr"]))

    if eval_interval_seconds <= 0:
        raise ValueError(f"eval_interval_seconds must be positive, got {eval_interval_seconds!r}")
    step_sec = min(float(eval_interval_seconds), for_sec)

    sm = AlertRuleStateMachine(alert_name, ast, for_sec)
    t = float(start_time)
    steps_evaluated = 0

    def _agg_state(ticks: list[AlertTransitionTick]) -> str:
        states = {tk.state for tk in ticks}
        if "firing" in states:
            return "firing"
        if "pending" in states:
            return "pending"
        return "inactive"

    # Phase 1: Sub-`for` transient breach must stay strictly `pending` and reset cleanly to `inactive`.
    premature_firing_prevented = True
    t0_ticks = sm.step(healthy_ds_fn(t), t)
    steps_evaluated += 1
    if _agg_state(t0_ticks) != "inactive":
        premature_firing_prevented = False
    t += step_sec

    sub_ticks = max(1, int(math.ceil(for_sec / step_sec)) - 1) if for_sec > step_sec else 1
    if for_sec > 0.0:
        transient_start = t
        for _ in range(sub_ticks):
            if (t - transient_start) >= for_sec - 1e-9:
                break
            ticks = sm.step(breach_ds_fn(t), t)
            steps_evaluated += 1
            if _agg_state(ticks) != "pending":
                premature_firing_prevented = False
            t += step_sec
        # Heal back to healthy -> must return to inactive and drop transient activeAt.
        heal_ticks = sm.step(healthy_ds_fn(t), t)
        steps_evaluated += 1
        if _agg_state(heal_ticks) != "inactive":
            premature_firing_prevented = False
        t += step_sec

    # Phase 2: Sustained breach past the full `for` window -> inactive -> pending -> firing -> inactive.
    observed_transitions: list[str] = []

    def _record(state: str) -> None:
        if not observed_transitions or observed_transitions[-1] != state:
            observed_transitions.append(state)

    pre_ticks = sm.step(healthy_ds_fn(t), t)
    steps_evaluated += 1
    _record(_agg_state(pre_ticks))
    t += step_sec

    first_active_at: float | None = None
    fired_at: float | None = None
    active_at_preserved = True

    sustained_start = t
    needed_steps = int(math.ceil(for_sec / step_sec)) + 2
    for _ in range(needed_steps):
        ticks = sm.step(breach_ds_fn(t), t)
        steps_evaluated += 1
        agg = _agg_state(ticks)
        _record(agg)
        active_ticks = [tk for tk in ticks if tk.state in {"pending", "firing"}]
        if active_ticks:
            tick_active = active_ticks[0].active_at
            if first_active_at is None:
                first_active_at = tick_active
            elif tick_active != first_active_at:
                active_at_preserved = False
            if agg == "firing" and fired_at is None:
                fired_at = t
        t += step_sec

    post_ticks = sm.step(healthy_ds_fn(t), t)
    steps_evaluated += 1
    post_state = _agg_state(post_ticks)
    _record(post_state)
    recovered = post_state == "inactive"

    elapsed = (fired_at - first_active_at) if (fired_at is not None and first_active_at is not None) else None
    expected_sequence = ("inactive", "pending", "firing", "inactive") if for_sec > 0.0 else ("inactive", "firing", "inactive")
    elapsed_ok = (
        elapsed is not None
        and elapsed >= for_sec - 1e-9
        and elapsed < for_sec + step_sec + 1e-9
        and first_active_at == sustained_start
    )
    passed = (
        tuple(observed_transitions) == expected_sequence
        and active_at_preserved
        and premature_firing_prevented
        and recovered
        and elapsed_ok
    )

    return ForWindowSimulationOutcome(
        alert=alert_name,
        ceiling_id=ceiling_id,
        for_duration=for_raw,
        for_seconds=for_sec,
        eval_interval_seconds=step_sec,
        steps_evaluated=steps_evaluated,
        observed_states=tuple(observed_transitions),
        active_at_iso=_format_utc_iso(first_active_at) if first_active_at is not None else None,
        fired_at_iso=_format_utc_iso(fired_at) if fired_at is not None else None,
        elapsed_pending_to_firing_seconds=round(elapsed, 3) if elapsed is not None else None,
        active_at_preserved_across_firing=active_at_preserved,
        premature_firing_prevented=premature_firing_prevented,
        recovered_to_inactive=recovered,
        passed=passed,
    )


def evaluate_for_window_transitions(
    prom_rule_doc: dict[str, Any],
    installation: dict[str, Any],
    *,
    start_time: float = 1_764_633_600.0,
    eval_interval_seconds: float | None = None,
) -> tuple[ForWindowSimulationOutcome, ...]:
    """Runs multi-step `for`-window simulations across every required W42 alert rule."""
    rules_by_name = {
        str(r["alert"]): r for r in _extract_rules(prom_rule_doc) if isinstance(r.get("alert"), str)
    }
    step_sec = (
        float(eval_interval_seconds)
        if eval_interval_seconds is not None
        else _extract_group_interval_seconds(prom_rule_doc, default=30.0)
    )
    outcomes: list[ForWindowSimulationOutcome] = []
    for alert_name in REQUIRED_ALERT_NAMES:
        rule = rules_by_name.get(alert_name)
        if rule is None:
            continue
        expr = rule.get("expr")
        for_dur = rule.get("for")
        if not isinstance(expr, str) or not isinstance(for_dur, str):
            continue
        try:
            parse_promql(expr)
            parse_prom_duration_seconds(for_dur)
        except PromQLSyntaxError:
            continue
        outcomes.append(
            simulate_rule_for_window(
                rule,
                healthy_ds_fn=lambda ts: build_healthy_dataset(installation, eval_time=ts),
                breach_ds_fn=lambda ts, target=alert_name: build_breach_dataset(installation, target, eval_time=ts),
                start_time=start_time,
                eval_interval_seconds=step_sec,
            )
        )
    return tuple(outcomes)


def evaluate_seeded_alerts(
    prom_rule_doc: dict[str, Any],
    installation: dict[str, Any],
    *,
    eval_time: float = 1000.0,
    verify_for_windows: bool = True,
) -> AlertEvalReport:
    """Validates PrometheusRule metadata/PromQL and proves every W42 alert fires on seeded breach and `for` window."""
    rules_by_name, violations = validate_prometheus_rule(prom_rule_doc, installation)
    parsed_asts: dict[str, tuple[Any, ...]] = {}
    for alert_name, rule in rules_by_name.items():
        expr = rule.get("expr")
        if isinstance(expr, str) and expr.strip():
            try:
                parsed_asts[alert_name] = parse_promql(expr)
            except PromQLSyntaxError:
                pass

    healthy_ds = build_healthy_dataset(installation, eval_time=eval_time)
    per_rule: list[RuleEvalOutcome] = []

    for alert_name in REQUIRED_ALERT_NAMES:
        if alert_name not in parsed_asts:
            continue
        rule = rules_by_name[alert_name]
        ast = parsed_asts[alert_name]
        top_cmp = extract_top_level_threshold(ast)
        comparator = top_cmp[0] if top_cmp else "?"
        threshold = top_cmp[1] if top_cmp else math.nan
        ceiling_id = str(rule.get("labels", {}).get("ceiling_id", ""))

        try:
            healthy_samples = evaluate_promql(ast, healthy_ds, eval_time=eval_time)
        except PromQLEvalError as exc:
            violations.append(f"EVAL_HEALTHY_ERROR_{alert_name}: {exc}")
            healthy_samples = []

        breach_ds = build_breach_dataset(installation, alert_name, eval_time=eval_time)
        try:
            breach_samples = evaluate_promql(ast, breach_ds, eval_time=eval_time)
        except PromQLEvalError as exc:
            violations.append(f"EVAL_BREACH_ERROR_{alert_name}: {exc}")
            breach_samples = []

        spurious: list[str] = []
        for other_name, other_ast in sorted(parsed_asts.items()):
            if other_name == alert_name:
                continue
            try:
                other_samples = evaluate_promql(other_ast, breach_ds, eval_time=eval_time)
            except PromQLEvalError as exc:
                violations.append(f"EVAL_CROSS_ERROR_{alert_name}_{other_name}: {exc}")
                continue
            if other_samples:
                spurious.append(other_name)

        healthy_fired = len(healthy_samples) > 0
        breach_fired = len(breach_samples) > 0
        if healthy_fired:
            violations.append(
                f"W42_HEALTHY_FALSE_POSITIVE_{alert_name}: alert fired on healthy baseline ({healthy_samples})"
            )
        if not breach_fired:
            violations.append(
                f"W42_BREACH_NOT_DETECTED_{alert_name}: alert failed to fire when synthetic breach was injected"
            )
        if spurious:
            violations.append(
                f"W42_SPURIOUS_CROSS_ALERT_{alert_name}: unrelated alert(s) fired on isolated breach: {spurious}"
            )

        per_rule.append(
            RuleEvalOutcome(
                alert=alert_name,
                ceiling_id=ceiling_id,
                threshold=threshold,
                comparator=comparator,
                healthy_fired=healthy_fired,
                breach_fired=breach_fired,
                spurious_alerts_on_breach=tuple(spurious),
                breach_samples=tuple({"labels": s.labels, "value": round(s.value, 6)} for s in breach_samples),
                passed=(not healthy_fired and breach_fired and not spurious),
            )
        )

    # Extra semantic edge-case proofs for Ceiling 4 & absent() guard so CLI `--rules` catches
    # subtle PromQL regressions (e.g. `and` instead of `or` in absent(), 0-Stream false positives,
    # broken KSM allowlist or missing kube_namespace_labels, missing `> 0` ip_max guard,
    # missing `node!=""` guard, or counter-reset false positives).
    if SIGNAL_HEALTH_ALERT_NAME in parsed_asts:
        sig_ast = parsed_asts[SIGNAL_HEALTH_ALERT_NAME]
        for awscni_metric in (
            "awscni_assigned_ip_addresses",
            "awscni_ip_max",
            "awscni_no_available_ip_addresses",
        ):
            ds_drop = [ts for ts in healthy_ds if ts.metric != awscni_metric]
            if not evaluate_promql(sig_ast, ds_drop, eval_time=eval_time):
                violations.append(
                    f"CEILING4_SIGNAL_GUARD_INCOMPLETE: {SIGNAL_HEALTH_ALERT_NAME} failed to fire when {awscni_metric} is absent"
                )
            ds_unlabelled = [
                TimeSeries(ts.metric, {}, ts.samples) if ts.metric == awscni_metric else ts for ts in healthy_ds
            ]
            if not evaluate_promql(sig_ast, ds_unlabelled, eval_time=eval_time):
                violations.append(
                    f"CEILING4_SIGNAL_GUARD_UNLABELLED: {SIGNAL_HEALTH_ALERT_NAME} failed to fire when {awscni_metric} lacks node label"
                )

        # (a) Healthy 0-Stream installation must stay silent (no empty-cluster false positive).
        zero_stream_ds = build_healthy_zero_stream_dataset(installation, eval_time=eval_time)
        if evaluate_promql(sig_ast, zero_stream_ds, eval_time=eval_time):
            violations.append(
                f"SIGNAL_GUARD_ZERO_STREAM_FALSE_POSITIVE: {SIGNAL_HEALTH_ALERT_NAME} fired on healthy 0-Stream installation"
            )

        # (b) N >= 1 Streams without ANY ONE of the allowlisted stream/pool/lifecycle labels must fire
        # (catches both completely broken and partial --metric-labels-allowlist configurations).
        prom_prefix = sanitize_prom_label_prefix(installation["labelPrefix"])
        for req_ns_label in (
            f"label_{prom_prefix}_stream",
            f"label_{prom_prefix}_pool",
            f"label_{prom_prefix}_lifecycle",
        ):
            ds_broken_allowlist = [
                TimeSeries(ts.metric, {k: v for k, v in ts.labels.items() if k != req_ns_label}, ts.samples)
                if ts.metric == "kube_namespace_labels" and ts.labels.get("namespace", "").startswith("stream-")
                else ts
                for ts in healthy_ds
            ]
            if not evaluate_promql(sig_ast, ds_broken_allowlist, eval_time=eval_time):
                violations.append(
                    f"SIGNAL_GUARD_ALLOWLIST_MISSING: {SIGNAL_HEALTH_ALERT_NAME} failed to fire when stream-* namespaces lack {req_ns_label}"
                )

        # (c) Missing kube_namespace_labels entirely must fire at both N >= 1 and N = 0.
        ds_no_ksm_ns_active = [ts for ts in healthy_ds if ts.metric != "kube_namespace_labels"]
        if not evaluate_promql(sig_ast, ds_no_ksm_ns_active, eval_time=eval_time):
            violations.append(
                f"SIGNAL_GUARD_KSM_NAMESPACE_MISSING: {SIGNAL_HEALTH_ALERT_NAME} failed to fire when kube_namespace_labels is absent (N>=1)"
            )
        ds_no_ksm_ns_zero = [ts for ts in zero_stream_ds if ts.metric != "kube_namespace_labels"]
        if not evaluate_promql(sig_ast, ds_no_ksm_ns_zero, eval_time=eval_time):
            violations.append(
                f"SIGNAL_GUARD_KSM_NAMESPACE_MISSING_ZERO_STREAM: {SIGNAL_HEALTH_ALERT_NAME} failed to fire when kube_namespace_labels is absent (N=0)"
            )

    if "WorkspaceHostNodePodIpUtilizationHigh" in parsed_asts:
        util_ast = parsed_asts["WorkspaceHostNodePodIpUtilizationHigh"]
        ds_zero_max = [
            TimeSeries("awscni_assigned_ip_addresses", {"node": "edge-node"}, ((eval_time, 10.0),)),
            TimeSeries("awscni_ip_max", {"node": "edge-node"}, ((eval_time, 0.0),)),
        ]
        if evaluate_promql(util_ast, ds_zero_max, eval_time=eval_time):
            violations.append(
                "CEILING4_ZERO_IP_MAX_FALSE_POSITIVE: WorkspaceHostNodePodIpUtilizationHigh fired when awscni_ip_max == 0"
            )
        ds_unlabelled_util = [
            TimeSeries("awscni_assigned_ip_addresses", {}, ((eval_time, 55.0),)),
            TimeSeries("awscni_ip_max", {}, ((eval_time, 58.0),)),
        ]
        if evaluate_promql(util_ast, ds_unlabelled_util, eval_time=eval_time):
            violations.append(
                "CEILING4_UTIL_UNLABELLED_MATCH: WorkspaceHostNodePodIpUtilizationHigh matched series without node label"
            )

    if "WorkspaceHostPodIpExhausted" in parsed_asts:
        exh_ast = parsed_asts["WorkspaceHostPodIpExhausted"]
        t0 = eval_time - 270.0
        ds_reset_zero = [
            TimeSeries(
                "awscni_no_available_ip_addresses",
                {"node": "edge-node"},
                ((t0, 5.0), (eval_time - 150.0, 5.0), (eval_time - 60.0, 0.0), (eval_time, 0.0)),
            )
        ]
        if evaluate_promql(exh_ast, ds_reset_zero, eval_time=eval_time):
            violations.append(
                "CEILING4_EXHAUST_RESET_FALSE_POSITIVE: WorkspaceHostPodIpExhausted fired on clean counter reset to 0"
            )
        ds_unlabelled_exh = [
            TimeSeries("awscni_no_available_ip_addresses", {}, ((t0, 0.0), (eval_time, 3.0)))
        ]
        if evaluate_promql(exh_ast, ds_unlabelled_exh, eval_time=eval_time):
            violations.append(
                "CEILING4_EXHAUST_UNLABELLED_MATCH: WorkspaceHostPodIpExhausted matched series without node label"
            )

    for_window_results: tuple[ForWindowSimulationOutcome, ...] = ()
    if verify_for_windows:
        for_window_results = evaluate_for_window_transitions(prom_rule_doc, installation)
        for fw in for_window_results:
            if not fw.passed:
                violations.append(
                    f"W42_FOR_WINDOW_FAILED_{fw.alert}: states={fw.observed_states} "
                    f"for={fw.for_duration} elapsed={fw.elapsed_pending_to_firing_seconds}s "
                    f"active_at_preserved={fw.active_at_preserved_across_firing} "
                    f"premature_prevented={fw.premature_firing_prevented} "
                    f"recovered={fw.recovered_to_inactive}"
                )

    ceilings_covered = tuple(
        sorted(
            {
                outcome.ceiling_id
                for outcome in per_rule
                if outcome.passed and outcome.ceiling_id in REQUIRED_CEILINGS
            }
        )
    )
    signal_guard_ok = any(
        outcome.alert == SIGNAL_HEALTH_ALERT_NAME and outcome.passed for outcome in per_rule
    )
    all_ceilings_ok = set(ceilings_covered) == set(REQUIRED_CEILINGS) and signal_guard_ok
    for_windows_ok = (not verify_for_windows) or (
        len(for_window_results) == len(REQUIRED_ALERT_NAMES) and all(fw.passed for fw in for_window_results)
    )
    passed = (
        not violations
        and all_ceilings_ok
        and len(per_rule) == len(REQUIRED_ALERT_NAMES)
        and for_windows_ok
    )

    core = installation.get("core")
    alerts_ns = (
        str(core["telemetry"]["service"]).split("/", 1)[0]
        if isinstance(core, dict)
        else str(installation["controller"]["namespace"])
    )
    return AlertEvalReport(
        installation_name=str(installation["name"]),
        telemetry_namespace=alerts_ns,
        delivery_namespace=str(installation["delivery"]["namespace"]),
        label_prefix=str(installation["labelPrefix"]),
        rules_checked=len(per_rule),
        ceilings_covered=ceilings_covered,
        violations=tuple(sorted(set(violations))),
        per_rule_results=tuple(per_rule),
        passed=passed,
        for_window_results=for_window_results,
    )


def load_prometheus_rule_from_yaml(path: Path) -> dict[str, Any]:
    docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d is not None]
    prom_rules = [d for d in docs if isinstance(d, dict) and d.get("kind") == "PrometheusRule"]
    if len(prom_rules) != 1:
        raise ValueError(f"expected exactly 1 PrometheusRule in {path}, found {len(prom_rules)}")
    return prom_rules[0]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate rendered PrometheusRule and run W42 synthetic threshold & for-window firing tests."
    )
    parser.add_argument("--rules", type=Path, required=True, help="Path to rendered YAML containing PrometheusRule.")
    parser.add_argument("--installation", type=Path, required=True, help="Path to installation.yaml declaration.")
    parser.add_argument(
        "--skip-for-windows",
        action="store_true",
        default=False,
        help="Skip multi-step for-window (1-30m) inactive->pending->firing state-machine simulation.",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report to stdout.")
    args = parser.parse_args(argv)

    inst_doc = yaml.safe_load(args.installation.read_text(encoding="utf-8"))
    if not isinstance(inst_doc, dict) or not isinstance(inst_doc.get("installation"), dict):
        print("error: --installation must contain top-level `installation` mapping", file=sys.stderr)
        return 2

    prom_rule = load_prometheus_rule_from_yaml(args.rules)
    report = evaluate_seeded_alerts(
        prom_rule,
        inst_doc["installation"],
        verify_for_windows=not args.skip_for_windows,
    )

    if args.as_json:
        print(json.dumps(asdict(report), indent=2, sort_keys=True))
    else:
        status = "PASS" if report.passed else "FAIL"
        fw_pass = sum(1 for fw in report.for_window_results if fw.passed)
        print(
            f"alert-eval [{status}]: installation={report.installation_name} "
            f"rules={report.rules_checked}/{len(REQUIRED_ALERT_NAMES)} "
            f"ceilings={len(report.ceilings_covered)}/{len(REQUIRED_CEILINGS)} "
            f"for_windows={fw_pass}/{len(report.for_window_results)}"
        )
        for item in report.per_rule_results:
            tag = "OK" if item.passed else "FAIL"
            print(
                f"  [{tag}] {item.alert} ({item.ceiling_id}): "
                f"healthy_fired={item.healthy_fired} breach_fired={item.breach_fired} "
                f"threshold={item.comparator}{item.threshold}"
            )
        for fw in report.for_window_results:
            tag = "OK" if fw.passed else "FAIL"
            print(
                f"  [for:{tag}] {fw.alert} ({fw.for_duration}, interval={fw.eval_interval_seconds:g}s): "
                f"states={' -> '.join(fw.observed_states)} activeAt={fw.active_at_iso} "
                f"firedAt={fw.fired_at_iso} elapsed={fw.elapsed_pending_to_firing_seconds}s"
            )
        for v in report.violations:
            print(f"  VIOLATION: {v}", file=sys.stderr)

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
