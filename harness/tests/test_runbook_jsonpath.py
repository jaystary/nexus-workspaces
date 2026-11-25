#!/usr/bin/env python3
# Feature: WS9
"""Regression checks for kubectl jsonpath and custom-columns dot-escaping in docs and runbooks."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCS_DIR = REPO_ROOT / "docs"
RUNBOOKS_DIR = DOCS_DIR / "runbooks"
RESTORE_RUNBOOK = RUNBOOKS_DIR / "restore-admin-stream.md"

OUTPUT_KINDS = ("jsonpath-as-json", "jsonpath", "custom-columns")
OUTPUT_START_RE = re.compile(r"(?P<kind>jsonpath-as-json|jsonpath|custom-columns)=")

# Matches any shell variable expansion ($VAR or ${VAR...}).
ANY_VAR_RE = re.compile(
    r"\$\{(?P<braced>[A-Za-z_][A-Za-z0-9_]*)(?P<op>[^}]*)\}"
    r"|\$(?P<plain>[A-Za-z_][A-Za-z0-9_]*)\b"
)

# Assignment of a pre-escaped helper variable (not on a commented line), e.g.:
#   export ESCAPED_LABEL_PREFIX="${LABEL_PREFIX//./\\.}"
#   ESCAPED_LABEL_PREFIX="$(printf '%s' "${LABEL_PREFIX}" | sed 's/\./\\./g')"
ESCAPED_VAR_DEF_RE = re.compile(
    r"^\s*(?:export\s+)?(?P<name>(?=[A-Za-z_])(?:[A-Za-z0-9_]*ESCAPED[A-Za-z0-9_]*PREFIX[A-Za-z0-9_]*"
    r"|[A-Za-z0-9_]*PREFIX[A-Za-z0-9_]*ESCAPED[A-Za-z0-9_]*))="
    r"(?P<rhs>[^#\n]+)$",
    re.IGNORECASE,
)
DOT_ESCAPE_RHS_RE = re.compile(
    r"//\./\\\\\."
    r"|sed\b[^#\n]*s(?P<d>[/|#:])\\\.(?P=d)\\\\\.(?P=d)g"
)

# Bracketed and dot-notation key lookups on Kubernetes map fields whose keys may contain dots.
BRACKET_KEY_RE = re.compile(
    r"(?:\.metadata\.(?:annotations|labels)|\.binaryData|\.data)\[(?P<q>['\"])(?P<key>[^\]\n]+?)(?P=q)\]"
)
DOT_KEY_RE = re.compile(
    r"(?:\.metadata\.(?:annotations|labels)|\.binaryData|\.data)\.(?P<key>[^\s'\"}\],]+)"
)


@dataclass(frozen=True)
class ShellSegment:
    quote: str  # "dq", "sq", or "bare"
    text: str


@dataclass(frozen=True)
class OutputExpression:
    lineno: int
    kind: str
    segments: tuple[ShellSegment, ...]


def _has_unescaped_dot(segment: str) -> bool:
    """Returns True if segment contains a '.' not preceded by an odd number of backslashes."""
    idx = 0
    while True:
        pos = segment.find(".", idx)
        if pos == -1:
            return False
        backslashes = 0
        cursor = pos - 1
        while cursor >= 0 and segment[cursor] == "\\":
            backslashes += 1
            cursor -= 1
        if backslashes % 2 == 0:
            return True
        idx = pos + 1


def _quote_at_position(line: str, target: int) -> str:
    """Determines shell quote state ('bare', 'sq', 'dq') at byte index target, tracking $(...) nesting."""
    state = "bare"
    cmd_subst_stack: list[str] = []
    i = 0
    while i < target:
        ch = line[i]
        if state == "bare":
            if ch == "\\" and i + 1 < target:
                i += 2
                continue
            if ch == "$" and i + 1 < target and line[i + 1] == "(":
                cmd_subst_stack.append(state)
                state = "bare"
                i += 2
                continue
            if ch == ")" and cmd_subst_stack:
                state = cmd_subst_stack.pop()
                i += 1
                continue
            if ch == "'":
                state = "sq"
            elif ch == '"':
                state = "dq"
        elif state == "sq":
            if ch == "'":
                state = "bare"
        elif state == "dq":
            if ch == "\\" and i + 1 < target:
                i += 2
                continue
            if ch == "$" and i + 1 < target and line[i + 1] == "(":
                cmd_subst_stack.append(state)
                state = "bare"
                i += 2
                continue
            if ch == '"':
                state = "bare"
        i += 1
    return state


def _scan_shell_word_segments(line: str, start: int, initial_state: str) -> tuple[list[ShellSegment], int]:
    """Scans a single shell word from start until unquoted delimiter, preserving per-segment quote state."""
    segments: list[ShellSegment] = []
    state = initial_state
    buf: list[str] = []
    i = start
    n = len(line)

    def flush() -> None:
        if buf:
            segments.append(ShellSegment(quote=state, text="".join(buf)))
            buf.clear()

    while i < n:
        ch = line[i]
        if state == "bare":
            if ch.isspace() or ch in ";|&)`":
                break
            if ch == "\\" and i + 1 < n:
                buf.append(line[i : i + 2])
                i += 2
                continue
            if ch == "'":
                flush()
                state = "sq"
                i += 1
                continue
            if ch == '"':
                flush()
                state = "dq"
                i += 1
                continue
            buf.append(ch)
            i += 1
        elif state == "sq":
            if ch == "'":
                flush()
                state = "bare"
                i += 1
                continue
            buf.append(ch)
            i += 1
        elif state == "dq":
            if ch == "\\" and i + 1 < n:
                buf.append(line[i : i + 2])
                i += 2
                continue
            if ch == '"':
                flush()
                state = "bare"
                i += 1
                continue
            buf.append(ch)
            i += 1

    flush()
    return segments, i


def extract_output_expressions(text: str) -> list[OutputExpression]:
    """Extracts every kubectl jsonpath / jsonpath-as-json / custom-columns expression with shell quote spans."""
    found: list[OutputExpression] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        pos = 0
        while pos < len(line):
            match = OUTPUT_START_RE.search(line, pos)
            if match is None:
                break
            # Skip non-argument matches (e.g. prose or word substrings like myjsonpath=).
            start = match.start()
            if start > 0 and line[start - 1] not in (" ", "\t", '"', "'", "=", "`"):
                pos = match.end()
                continue
            initial_state = _quote_at_position(line, match.end())
            segments, end_pos = _scan_shell_word_segments(line, match.end(), initial_state)
            if segments:
                found.append(OutputExpression(lineno=lineno, kind=match.group("kind"), segments=tuple(segments)))
            pos = max(end_pos, match.end())
    return found


def _unescape_dq_literal(text: str) -> str:
    r"""Applies shell double-quote backslash reduction (\\, \", \$, \`) outside variable expansions."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "\\" and i + 1 < n and text[i + 1] in ('\\', '"', "$", "`"):
            out.append(text[i + 1])
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _unescape_bare_literal(text: str) -> str:
    """Applies unquoted shell backslash removal."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "\\" and i + 1 < n:
            out.append(text[i + 1])
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _is_valid_escaped_var(
    var_name: str,
    op: str,
    *,
    quote: str,
    lineno: int,
    pre_escaped_defs: dict[str, int],
) -> bool:
    if quote == "sq":
        return False
    # Double-quoted "${VAR//./\\.}" or bare ${VAR//./\\.} (two backslashes in source -> '\.' passed to kubectl).
    if op == r"//./\\.":
        return True
    if op == "" and var_name in pre_escaped_defs and pre_escaped_defs[var_name] < lineno:
        return True
    return False


def _collect_pre_escaped_vars(text: str) -> dict[str, int]:
    """Maps pre-escaped *PREFIX* variable names to their earliest non-comment dot-escaping definition line."""
    defs: dict[str, int] = {}
    for lineno, line in enumerate(text.splitlines(), start=1):
        match = ESCAPED_VAR_DEF_RE.match(line)
        if match and DOT_ESCAPE_RHS_RE.search(match.group("rhs")):
            defs.setdefault(match.group("name"), lineno)
    return defs


def find_unescaped_output_expr_issues(text: str, *, source: str) -> list[str]:
    """Checks every jsonpath/jsonpath-as-json/custom-columns expression for unescaped dotted keys or variables."""
    pre_escaped_defs = _collect_pre_escaped_vars(text)
    issues: list[str] = []

    for expr in extract_output_expressions(text):
        lineno = expr.lineno
        kind = expr.kind

        # Reconstruct the kubectl-visible expression while validating every variable expansion.
        evaluated_parts: list[str] = []
        for seg in expr.segments:
            if seg.quote == "sq":
                # Inside single quotes, shell never expands $VAR / ${VAR}.
                for vm in ANY_VAR_RE.finditer(seg.text):
                    issues.append(
                        f"{source}:{lineno}: {kind} places variable {vm.group(0)!r} inside single quotes "
                        f"(shell will not expand it)"
                    )
                evaluated_parts.append(seg.text)
                continue

            # Inside double-quoted or bare segments:
            # 1. Any *PREFIX* variable MUST dot-escape directly or reference an earlier pre-escaped definition.
            # 2. Replace valid dot-escaped vars with a dot-free placeholder; keep unescaped non-PREFIX vars
            #    as a sentinel so step 3 catches them if they appear inside annotation/label/data keys.
            def _replace_var(vm: re.Match[str], *, _quote: str = seg.quote) -> str:
                name = vm.group("braced") or vm.group("plain")
                assert name is not None
                op = vm.group("op") or ""
                if _is_valid_escaped_var(name, op, quote=_quote, lineno=lineno, pre_escaped_defs=pre_escaped_defs):
                    return "ESCAPED_VAR"
                if "PREFIX" in name.upper():
                    issues.append(
                        f"{source}:{lineno}: {kind} interpolates {vm.group(0)} without dot-escaping "
                        f"(use ${{{name}//./\\\\.}})"
                    )
                    return "ESCAPED_VAR"
                return f"UNESCAPED_VAR({vm.group(0)})"

            # Process literal slices around variable matches so backslash reduction runs only on literals.
            cursor = 0
            pieces: list[str] = []
            unescape = _unescape_dq_literal if seg.quote == "dq" else _unescape_bare_literal
            for vm in ANY_VAR_RE.finditer(seg.text):
                pieces.append(unescape(seg.text[cursor : vm.start()]))
                pieces.append(_replace_var(vm))
                cursor = vm.end()
            pieces.append(unescape(seg.text[cursor:]))
            evaluated_parts.append("".join(pieces))

        evaluated = "".join(evaluated_parts)

        # 3. Bracketed annotation/label/data/binaryData lookups across all output kinds:
        #    - double-quoted bracket keys fail kubectl's jsonpath parser ('invalid array index')
        #    - literal dots or unescaped variables inside bracket keys break dotted-key lookup
        for bm in BRACKET_KEY_RE.finditer(evaluated):
            quote = bm.group("q")
            key = bm.group("key")
            if quote == '"':
                issues.append(
                    f"{source}:{lineno}: {kind} uses double-quoted bracket key [{quote}{key}{quote}] "
                    f"(kubectl requires single quotes)"
                )
            if "UNESCAPED_VAR(" in key:
                issues.append(
                    f"{source}:{lineno}: {kind} bracket key '{key}' interpolates a variable without dot-escaping"
                )
            elif _has_unescaped_dot(key):
                issues.append(f"{source}:{lineno}: {kind} bracket key '{key}' contains an unescaped '.'")

        # 4. Dot-notation annotation/label/data/binaryData lookups across all output kinds.
        for dm in DOT_KEY_RE.finditer(evaluated):
            key = dm.group("key")
            if "UNESCAPED_VAR(" in key:
                issues.append(
                    f"{source}:{lineno}: {kind} key '{key}' interpolates a variable without dot-escaping"
                )
            elif _has_unescaped_dot(key):
                issues.append(f"{source}:{lineno}: {kind} key '{key}' contains an unescaped '.'")

    return issues


def extract_section3_kubectl_lines(runbook_text: str) -> tuple[str, str, str]:
    """Extracts the section 3 custom-columns, SNAP_MODE, and origin commands from restore-admin-stream.md."""
    in_section_3 = False
    lines = runbook_text.splitlines()
    custom_cols_lines: list[str] = []
    collecting_cc = False
    snap_mode_line = ""
    origin_line = ""

    for line in lines:
        if line.startswith("## 3."):
            in_section_3 = True
            continue
        if in_section_3 and line.startswith("## "):
            break
        if not in_section_3:
            continue
        if line.startswith("kubectl ") and "get volumesnapshots" in line:
            custom_cols_lines = [line]
            collecting_cc = line.rstrip().endswith("\\")
            continue
        if collecting_cc:
            custom_cols_lines.append(line)
            if not line.rstrip().endswith("\\"):
                collecting_cc = False
        if line.startswith("export SNAP_MODE="):
            snap_mode_line = line
        elif line.startswith("origin="):
            origin_line = line

    if not custom_cols_lines or not snap_mode_line or not origin_line:
        raise AssertionError(
            "failed to locate section 3 custom-columns, SNAP_MODE, and origin commands in restore-admin-stream.md"
        )
    return "\n".join(custom_cols_lines), snap_mode_line, origin_line


def _expand_runbook_kubectl_argv(command_snippet: str, *, label_prefix: str) -> list[str]:
    """Executes the exact runbook shell line in bash with a stub kubectl and returns the argv kubectl received."""
    with tempfile.TemporaryDirectory(prefix="ws9-runbook-argv-") as tmp:
        tmp_path = Path(tmp)
        capture_file = tmp_path / "argv.json"
        fake_kubectl = tmp_path / "kubectl"
        py_code = (
            "import json, pathlib, sys; "
            f"pathlib.Path({str(capture_file)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8'); "
            "print('stub-output')"
        )
        fake_kubectl.write_text(
            f"#!/bin/sh\nexec {shlex.quote(sys.executable)} -c {shlex.quote(py_code)} \"$@\"\n",
            encoding="utf-8",
        )
        fake_kubectl.chmod(fake_kubectl.stat().st_mode | stat.S_IXUSR)

        env = {
            "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "NS": "stream-probe",
            "RELEASE": "vc-probe",
            "SNAP_NAME": "vc-probe-s-001",
            "LABEL_PREFIX": label_prefix,
        }
        proc = subprocess.run(
            ["bash", "-eu", "-c", command_snippet],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise AssertionError(f"bash failed expanding runbook snippet (rc={proc.returncode}):\n{proc.stderr}")
        return json.loads(capture_file.read_text(encoding="utf-8"))


class RunbookJsonpathAuditTest(unittest.TestCase):
    def test_all_runbooks_and_docs_escape_dots_in_jsonpath_and_custom_columns(self) -> None:
        runbooks = sorted(RUNBOOKS_DIR.glob("*.md"))
        self.assertTrue(runbooks, f"no runbooks found under {RUNBOOKS_DIR}")
        self.assertIn(RESTORE_RUNBOOK, runbooks)

        all_docs = sorted(DOCS_DIR.rglob("*.md"))
        self.assertTrue(all_docs, f"no markdown docs found under {DOCS_DIR}")

        issues: list[str] = []
        jsonpath_count = 0
        custom_columns_count = 0
        for doc in all_docs:
            text = doc.read_text(encoding="utf-8")
            exprs = extract_output_expressions(text)
            jsonpath_count += sum(1 for e in exprs if e.kind in ("jsonpath", "jsonpath-as-json"))
            custom_columns_count += sum(1 for e in exprs if e.kind == "custom-columns")
            issues.extend(find_unescaped_output_expr_issues(text, source=str(doc.relative_to(REPO_ROOT))))

        self.assertGreater(jsonpath_count, 0, "expected at least one jsonpath expression in docs/")
        self.assertGreater(custom_columns_count, 0, "expected at least one custom-columns expression in docs/")
        self.assertEqual(issues, [], "\n".join(issues))

    def test_planted_faults_are_rejected(self) -> None:
        bad_snippets = {
            "unescaped annotation bracket": (
                'export SNAP_MODE="$(kubectl -n "${NS}" get volumesnapshot "${SNAP_NAME}" '
                '-o "jsonpath={.metadata.annotations[\'${LABEL_PREFIX}/snapshot-mode\']}")"'
            ),
            "unescaped label brackets": (
                'origin="$(kubectl -n "${NS}" get volumesnapshot "${SNAP_NAME}" '
                '-o "jsonpath={.metadata.labels[\'${LABEL_PREFIX}/installation\']}/'
                '{.metadata.labels[\'${LABEL_PREFIX}/stream\']}")"'
            ),
            "unescaped dot notation with LABEL_PREFIX": (
                'kubectl get vs foo -o "jsonpath={.metadata.annotations.${LABEL_PREFIX}/snapshot-mode}"'
            ),
            "unescaped unbraced $LABEL_PREFIX": (
                'kubectl get vs foo -o "jsonpath={.metadata.annotations[\'$LABEL_PREFIX/snapshot-mode\']}"'
            ),
            "unescaped non-PREFIX variable in annotation key": (
                'kubectl get vs foo -o "jsonpath={.metadata.annotations[\'${DOMAIN}/snapshot-mode\']}"'
            ),
            "unescaped custom-columns": (
                'kubectl get vs -o custom-columns="MODE:.metadata.annotations.${LABEL_PREFIX}/snapshot-mode"'
            ),
            "unescaped jsonpath-as-json": (
                'kubectl get vs foo -o "jsonpath-as-json={.metadata.annotations[\'${LABEL_PREFIX}/snapshot-mode\']}"'
            ),
            "undefined ESCAPED_LABEL_PREFIX": (
                'kubectl get vs foo -o "jsonpath={.metadata.annotations[\'${ESCAPED_LABEL_PREFIX}/snapshot-mode\']}"'
            ),
            "commented-out ESCAPED_LABEL_PREFIX definition": (
                '# export ESCAPED_LABEL_PREFIX="${LABEL_PREFIX//./\\\\.}"\n'
                'kubectl get vs foo -o "jsonpath={.metadata.annotations[\'${ESCAPED_LABEL_PREFIX}/snapshot-mode\']}"'
            ),
            "post-use ESCAPED_LABEL_PREFIX definition": (
                'kubectl get vs foo -o "jsonpath={.metadata.annotations[\'${ESCAPED_LABEL_PREFIX}/snapshot-mode\']}"\n'
                'export ESCAPED_LABEL_PREFIX="${LABEL_PREFIX//./\\\\.}"'
            ),
            "unrelated sed in ESCAPED_LABEL_PREFIX definition": (
                "export ESCAPED_LABEL_PREFIX=\"$(printf '%s' \"${LABEL_PREFIX}\" | sed 's/x/y/')\"\n"
                'kubectl get vs foo -o "jsonpath={.metadata.annotations[\'${ESCAPED_LABEL_PREFIX}/snapshot-mode\']}"'
            ),
            "variable inside single quotes": (
                "kubectl get vs foo -o 'jsonpath={.metadata.annotations.${LABEL_PREFIX//./\\\\.}/snapshot-mode}'"
            ),
            "mixed-quote splice with unescaped variable": (
                "kubectl get vs foo -o jsonpath='{.metadata.annotations['\"${LABEL_PREFIX}\"'/snapshot-mode']}'"
            ),
            "double-quoted bracket key in single-quoted arg": (
                'kubectl get vs foo -o \'jsonpath={.metadata.annotations["ws\\.example\\.invalid/snapshot-mode"]}\''
            ),
            "escaped double-quoted bracket key in double-quoted arg": (
                'kubectl get vs foo -o "jsonpath={.metadata.annotations[\\"${LABEL_PREFIX//./\\\\.}/snapshot-mode\\"]}"'
            ),
            "literal dotted annotation key": (
                'kubectl get vs foo -o "jsonpath={.metadata.annotations[\'ws.example.invalid/snapshot-mode\']}"'
            ),
            "literal dotted custom-columns dot key": (
                'kubectl get vs -o custom-columns="MODE:.metadata.annotations.ws.example.invalid/snapshot-mode"'
            ),
            "literal dotted custom-columns bracket key": (
                'kubectl get vs -o custom-columns="MODE:.metadata.annotations[\'ws.example.invalid/snapshot-mode\']"'
            ),
            "literal dotted custom-columns .data key": (
                'kubectl get cm -o custom-columns="CA:.data.ca.pem"'
            ),
            "literal dotted .data dot key": (
                "kubectl get cm registry-ca -o jsonpath='{.data.ca.pem}'"
            ),
            "literal dotted .data bracket key": (
                'kubectl get cm registry-ca -o "jsonpath={.data[\'ca.pem\']}"'
            ),
            "literal dotted .binaryData dot key": (
                "kubectl get cm certs -o jsonpath='{.binaryData.ca.der}'"
            ),
            "single-backslash prefix substitution": (
                'kubectl get vs foo -o "jsonpath={.metadata.annotations[\'${LABEL_PREFIX//./\\.}/snapshot-mode\']}"'
            ),
        }
        for label, snippet in bad_snippets.items():
            with self.subTest(fault=label):
                found = find_unescaped_output_expr_issues(snippet, source="planted.md")
                self.assertTrue(found, f"expected violation for {label!r}, got none")

    def test_valid_escaped_patterns_pass(self) -> None:
        good_doc = "\n".join(
            [
                'export ESCAPED_LABEL_PREFIX="${LABEL_PREFIX//./\\\\.}"',
                "export SED_ESCAPED_PREFIX=\"$(printf '%s' \"${LABEL_PREFIX}\" | sed 's/\\./\\\\./g')\"",
                'kubectl get vs foo -o "jsonpath={.metadata.annotations[\'${LABEL_PREFIX//./\\\\.}/snapshot-mode\']}"',
                'kubectl get vs foo -o "jsonpath={.metadata.annotations[\'ws\\\\.example\\\\.invalid/snapshot-mode\']}"',
                'kubectl get vs foo -o "jsonpath={.metadata.labels[\'${ESCAPED_LABEL_PREFIX}/stream\']}"',
                'kubectl get vs foo -o "jsonpath={.metadata.labels[\'${SED_ESCAPED_PREFIX}/stream\']}"',
                'kubectl get vs -o custom-columns="MODE:.metadata.annotations.${LABEL_PREFIX//./\\\\.}/snapshot-mode"',
                "kubectl get cm registry-ca -o jsonpath='{.data.ca\\.pem}'",
                'kubectl get cm registry-ca -o "jsonpath={.data[\'ca\\\\.pem\']}"',
                "kubectl get cm certs -o jsonpath='{.binaryData.ca\\.der}'",
                'kubectl get crd foo -o jsonpath=\'{.status.conditions[?(@.type=="Established")].status}{"\\n"}\'',
            ]
        )
        self.assertEqual(find_unescaped_output_expr_issues(good_doc, source="good.md"), [])

    def test_restore_runbook_section3_bash_expansion(self) -> None:
        text = RESTORE_RUNBOOK.read_text(encoding="utf-8")
        cc_cmd, snap_mode_cmd, origin_cmd = extract_section3_kubectl_lines(text)

        for prefix, expected_esc in (
            ("ws.drill.example.invalid", r"ws\.drill\.example\.invalid"),
            ("ws-single", "ws-single"),
        ):
            with self.subTest(label_prefix=prefix):
                cc_argv = _expand_runbook_kubectl_argv(cc_cmd, label_prefix=prefix)
                cc_spec = next(arg for arg in cc_argv if arg.startswith("custom-columns="))
                self.assertIn(f"MODE:.metadata.annotations.{expected_esc}/snapshot-mode", cc_spec)
                self.assertIn(f"STREAM:.metadata.labels.{expected_esc}/stream", cc_spec)
                self.assertIn(f"INSTALLATION:.metadata.labels.{expected_esc}/installation", cc_spec)

                mode_argv = _expand_runbook_kubectl_argv(snap_mode_cmd, label_prefix=prefix)
                mode_spec = next(arg for arg in mode_argv if arg.startswith("jsonpath="))
                self.assertEqual(
                    mode_spec,
                    f"jsonpath={{.metadata.annotations['{expected_esc}/snapshot-mode']}}",
                )

                origin_argv = _expand_runbook_kubectl_argv(origin_cmd, label_prefix=prefix)
                origin_spec = next(arg for arg in origin_argv if arg.startswith("jsonpath="))
                self.assertEqual(
                    origin_spec,
                    f"jsonpath={{.metadata.labels['{expected_esc}/installation']}}"
                    f"/{{.metadata.labels['{expected_esc}/stream']}}",
                )


@unittest.skipUnless(shutil.which("kubectl"), "kubectl CLI is required")
class RunbookKubectlOfflineEvaluationTest(unittest.TestCase):
    """Evaluates the exact bash-expanded runbook jsonpath & custom-columns paths through real offline kubectl."""

    @staticmethod
    def _eval_kubectl_jsonpath(manifest_path: Path, jsonpath_arg: str) -> str:
        env = {**os.environ, "KUBECONFIG": os.devnull}
        proc = subprocess.run(
            [
                "kubectl",
                "annotate",
                "--local",
                "--dry-run=client",
                "-f",
                str(manifest_path),
                "ws.test.invalid/noop=1",
                "-o",
                jsonpath_arg,
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise AssertionError(
                f"offline kubectl jsonpath failed (rc={proc.returncode}) for {jsonpath_arg!r}:\n{proc.stderr}"
            )
        return proc.stdout

    def test_section3_jsonpath_and_custom_columns_paths_evaluate_cleanly(self) -> None:
        text = RESTORE_RUNBOOK.read_text(encoding="utf-8")
        cc_cmd, snap_mode_cmd, origin_cmd = extract_section3_kubectl_lines(text)

        for prefix in ("ws.drill.example.invalid", "ws-single"):
            with self.subTest(label_prefix=prefix), tempfile.TemporaryDirectory(prefix="ws9-kubectl-jp-") as tmp:
                manifest = Path(tmp) / "vs.yaml"
                manifest.write_text(
                    "apiVersion: snapshot.storage.k8s.io/v1\n"
                    "kind: VolumeSnapshot\n"
                    "metadata:\n"
                    "  name: vc-probe-s-001\n"
                    "  namespace: stream-probe\n"
                    "  annotations:\n"
                    f"    {prefix}/snapshot-mode: online-vcluster-kv\n"
                    "  labels:\n"
                    f"    {prefix}/installation: inst-sample\n"
                    f"    {prefix}/stream: probe\n"
                    "status:\n"
                    "  readyToUse: true\n",
                    encoding="utf-8",
                )

                cc_spec = next(
                    arg
                    for arg in _expand_runbook_kubectl_argv(cc_cmd, label_prefix=prefix)
                    if arg.startswith("custom-columns=")
                )
                cc_columns = dict(
                    entry.split(":", 1) for entry in cc_spec.removeprefix("custom-columns=").split(",")
                )
                self.assertEqual(self._eval_kubectl_jsonpath(manifest, f"jsonpath={{{cc_columns['MODE']}}}"), "online-vcluster-kv")
                self.assertEqual(self._eval_kubectl_jsonpath(manifest, f"jsonpath={{{cc_columns['STREAM']}}}"), "probe")
                self.assertEqual(self._eval_kubectl_jsonpath(manifest, f"jsonpath={{{cc_columns['INSTALLATION']}}}"), "inst-sample")

                mode_spec = next(
                    arg
                    for arg in _expand_runbook_kubectl_argv(snap_mode_cmd, label_prefix=prefix)
                    if arg.startswith("jsonpath=")
                )
                origin_spec = next(
                    arg
                    for arg in _expand_runbook_kubectl_argv(origin_cmd, label_prefix=prefix)
                    if arg.startswith("jsonpath=")
                )

                self.assertEqual(self._eval_kubectl_jsonpath(manifest, mode_spec), "online-vcluster-kv")
                self.assertEqual(self._eval_kubectl_jsonpath(manifest, origin_spec), "inst-sample/probe")

                # Planted fault: for a dotted prefix, unescaped jsonpath evaluates to empty string / '/'.
                if "." in prefix:
                    unescaped_mode = f"jsonpath={{.metadata.annotations['{prefix}/snapshot-mode']}}"
                    unescaped_origin = (
                        f"jsonpath={{.metadata.labels['{prefix}/installation']}}"
                        f"/{{.metadata.labels['{prefix}/stream']}}"
                    )
                    unescaped_dot = f"jsonpath={{.metadata.annotations.{prefix}/snapshot-mode}}"
                    self.assertEqual(self._eval_kubectl_jsonpath(manifest, unescaped_mode), "")
                    self.assertEqual(self._eval_kubectl_jsonpath(manifest, unescaped_origin), "/")
                    self.assertEqual(self._eval_kubectl_jsonpath(manifest, unescaped_dot), "")


if __name__ == "__main__":
    unittest.main()
