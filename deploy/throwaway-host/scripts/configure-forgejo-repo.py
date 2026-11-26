#!/usr/bin/env python3
# Feature: WS-INST-4, WS-ENT-2
"""Idempotently configures the throwaway-host Forgejo declaration repository webhook and branch protection.

Creates or updates:
  1. Repository webhook targeting `http://workspace-controller.<ns-ctrl>.svc.cluster.local:8080/webhooks/git`
     with the live HMAC secret from `Secret/<ns-ctrl>/git-webhook-hmac` (key `current`), `active: true`,
     `content_type: json`, and events `pull_request`, `pull_request_approved`, `pull_request_rejected`,
     `pull_request_sync`, `push`.
  2. Branch protection rule on `<branch>` (default `main`) with `enable_push: false`,
     `enable_status_check: true`, `status_check_contexts: ["<statusContext>/check", "<statusContext>/gate"]`,
     `block_on_outdated_branch: true`, and `block_on_official_review_requests: false`.

Reads tokens and webhook secrets strictly from files (never CLI argv) and never prints them.
"""

from __future__ import annotations

import argparse
import http.client
import json
from pathlib import Path
import re
import socket
import ssl
import sys
from typing import Any, Protocol, Sequence
import urllib.parse

REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
STATUS_CONTEXT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$")

DEFAULT_WEBHOOK_EVENTS: tuple[str, ...] = (
    "pull_request",
    "pull_request_review",
    "pull_request_approved",
    "pull_request_rejected",
    "pull_request_sync",
    "push",
)


class ForgejoApi(Protocol):
    def request(
        self, method: str, path: str, body: dict[str, Any] | None = None
    ) -> tuple[int, Any]: ...


class _SNIHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting to a port-forwarded TCP address while verifying TLS SNI against sni_host."""

    def __init__(
        self,
        connect_host: str,
        connect_port: int,
        *,
        sni_host: str,
        context: ssl.SSLContext,
        timeout: float = 30.0,
    ) -> None:
        super().__init__(connect_host, connect_port, timeout=timeout, context=context)
        self._sni_host = sni_host

    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni_host)


class ForgejoClient:
    """Minimal stdlib Forgejo v1 REST API client with strict TLS verification and zero secret logging."""

    def __init__(
        self,
        *,
        connect_host: str,
        connect_port: int,
        sni_host: str,
        host_header: str,
        scheme: str,
        token: str,
        ca_file: Path | None = None,
        timeout: float = 30.0,
    ) -> None:
        self._connect_host = connect_host
        self._connect_port = connect_port
        self._sni_host = sni_host
        self._host_header = host_header
        self._scheme = scheme
        self._token = token
        self._timeout = timeout
        self._ssl_ctx: ssl.SSLContext | None = None
        if scheme == "https":
            ctx = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            self._ssl_ctx = ctx

    def request(
        self, method: str, path: str, body: dict[str, Any] | None = None
    ) -> tuple[int, Any]:
        conn: http.client.HTTPConnection
        if self._scheme == "https":
            assert self._ssl_ctx is not None
            conn = _SNIHTTPSConnection(
                self._connect_host,
                self._connect_port,
                sni_host=self._sni_host,
                context=self._ssl_ctx,
                timeout=self._timeout,
            )
        else:
            conn = http.client.HTTPConnection(
                self._connect_host, self._connect_port, timeout=self._timeout
            )
        headers = {
            "Host": self._host_header,
            "Authorization": f"token {self._token}",
            "Accept": "application/json",
        }
        payload: bytes | None = None
        if body is not None:
            payload = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
            headers["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
        finally:
            conn.close()
        parsed: Any = None
        if raw:
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = raw.decode("utf-8", errors="replace")[:200]
        return status, parsed


def _validate_inputs(
    *,
    repo_slug: str,
    branch: str,
    webhook_url: str,
    status_context: str,
    secret: str,
    token: str = "",
) -> None:
    if not REPO_SLUG_RE.fullmatch(repo_slug) or ".." in repo_slug or repo_slug.endswith(".git"):
        raise ValueError(f"invalid repository slug {repo_slug!r}: expected <owner>/<name> without .git")
    if not branch or any(ch.isspace() for ch in branch):
        raise ValueError(f"branch must be non-empty without whitespace, got {branch!r}")
    parsed = urllib.parse.urlsplit(webhook_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or not parsed.path:
        raise ValueError(f"webhook URL must be an absolute http(s) URL, got {webhook_url!r}")
    if not STATUS_CONTEXT_RE.fullmatch(status_context):
        raise ValueError(f"invalid status context {status_context!r}")
    if not secret:
        raise ValueError("webhook secret must be non-empty")
    if any(ch in ("\r", "\n", "\x00") for ch in secret):
        raise ValueError("webhook secret contains forbidden newline or NUL character")
    if token and any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in token):
        raise ValueError("Forgejo token contains forbidden whitespace or control characters")


def build_webhook_payload(
    *,
    webhook_url: str,
    secret: str,
    events: Sequence[str] = DEFAULT_WEBHOOK_EVENTS,
    for_patch: bool = False,
) -> dict[str, Any]:
    """Builds the Forgejo repository webhook JSON payload."""
    event_list = list(events)
    if not event_list or any(not isinstance(e, str) or not e for e in event_list):
        raise ValueError("webhook events must be a non-empty list of strings")
    payload: dict[str, Any] = {
        "active": True,
        "events": event_list,
        "config": {
            "url": webhook_url,
            "content_type": "json",
            "secret": secret,
        },
    }
    if not for_patch:
        payload["type"] = "forgejo"
    return payload


def build_branch_protection_payload(
    *,
    branch: str,
    status_context: str,
    extra_status_contexts: Sequence[str] = (),
) -> dict[str, Any]:
    """Builds the complete Forgejo branch protection rule payload enforcing check + gate (+ optional extra contexts) + up-to-date branch (including admins)."""
    contexts: list[str] = [f"{status_context}/check", f"{status_context}/gate"]
    for raw_ctx in extra_status_contexts:
        ctx = raw_ctx.strip()
        if not ctx:
            continue
        if not STATUS_CONTEXT_RE.fullmatch(ctx):
            raise ValueError(f"invalid extra status context {ctx!r}")
        if ctx not in contexts:
            contexts.append(ctx)
    return {
        "rule_name": branch,
        "apply_to_admins": True,
        "enable_push": False,
        "enable_push_whitelist": False,
        "push_whitelist_usernames": [],
        "push_whitelist_teams": [],
        "push_whitelist_deploy_keys": False,
        "enable_merge_whitelist": False,
        "merge_whitelist_usernames": [],
        "merge_whitelist_teams": [],
        "enable_status_check": True,
        "status_check_contexts": contexts,
        "required_approvals": 0,
        "enable_approvals_whitelist": False,
        "approvals_whitelist_username": [],
        "approvals_whitelist_teams": [],
        "block_on_rejected_reviews": False,
        "block_on_official_review_requests": False,
        "block_on_outdated_branch": True,
        "dismiss_stale_approvals": False,
        "ignore_stale_approvals": False,
        "require_signed_commits": False,
        "protected_file_patterns": "",
        "unprotected_file_patterns": "",
    }


def reconcile_webhook(
    api: ForgejoApi,
    *,
    repo_slug: str,
    webhook_url: str,
    secret: str,
    events: Sequence[str] = DEFAULT_WEBHOOK_EVENTS,
) -> str:
    """Idempotently creates or recreates the Forgejo repository webhook targeting `webhook_url`.

    Forgejo's `PATCH /hooks/{id}` only updates `url` and `content_type` inside `config` and ignores
    `config.secret`, so any existing match is deleted and recreated to guarantee secret updates take effect.
    """
    hooks_path = f"/api/v1/repos/{repo_slug}/hooks"
    status, existing = api.request("GET", hooks_path)
    if status != 200 or not isinstance(existing, list):
        raise RuntimeError(f"GET {hooks_path} failed with HTTP {status}")

    matched_ids: list[int] = []
    for hook in existing:
        if not isinstance(hook, dict):
            continue
        existing_url = (hook.get("config") or {}).get("url") or hook.get("url")
        if existing_url == webhook_url:
            hook_id = hook.get("id")
            if isinstance(hook_id, int) and not isinstance(hook_id, bool):
                matched_ids.append(hook_id)

    for hook_id in matched_ids:
        del_path = f"{hooks_path}/{hook_id}"
        d_status, _ = api.request("DELETE", del_path)
        if d_status not in (200, 204):
            raise RuntimeError(f"DELETE {del_path} failed with HTTP {d_status}")

    c_status, _ = api.request(
        "POST",
        hooks_path,
        build_webhook_payload(
            webhook_url=webhook_url, secret=secret, events=events, for_patch=False
        ),
    )
    if c_status not in (200, 201):
        raise RuntimeError(f"POST {hooks_path} failed with HTTP {c_status}")
    return "recreated" if matched_ids else "created"


def reconcile_branch_protection(
    api: ForgejoApi,
    *,
    repo_slug: str,
    branch: str,
    status_context: str,
    extra_status_contexts: Sequence[str] = (),
) -> str:
    """Idempotently creates or recreates Forgejo branch protection on `branch`.

    Validates and builds the target payload BEFORE touching Forgejo so an invalid context can
    never delete an existing branch protection rule and leave `branch` unprotected. Deletes and
    recreates any existing rule for `branch` so stale fields (such as `enable_merge_whitelist`
    or `apply_to_admins: false`) cannot survive across re-runs.
    """
    payload = build_branch_protection_payload(
        branch=branch,
        status_context=status_context,
        extra_status_contexts=extra_status_contexts,
    )
    bp_path = f"/api/v1/repos/{repo_slug}/branch_protections"
    status, existing = api.request("GET", bp_path)
    if status != 200 or not isinstance(existing, list):
        raise RuntimeError(f"GET {bp_path} failed with HTTP {status}")

    matched_rule: str | None = None
    for rule in existing:
        if not isinstance(rule, dict):
            continue
        rule_name = rule.get("rule_name") or rule.get("branch_name")
        if rule_name == branch:
            matched_rule = rule_name
            break

    if matched_rule is not None:
        del_path = f"{bp_path}/{urllib.parse.quote(matched_rule, safe='')}"
        d_status, _ = api.request("DELETE", del_path)
        if d_status not in (200, 204):
            raise RuntimeError(f"DELETE {del_path} failed with HTTP {d_status}")

    c_status, _ = api.request("POST", bp_path, payload)
    if c_status not in (200, 201):
        raise RuntimeError(f"POST {bp_path} failed with HTTP {c_status}")
    return "recreated" if matched_rule is not None else "created"


def _read_secret_file(path: Path, label: str) -> str:
    if not path.is_file():
        raise ValueError(f"{label} does not exist: {path}")
    value = path.read_text(encoding="utf-8").strip("\r\n")
    if not value:
        raise ValueError(f"{label} is empty")
    return value


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Idempotently configure Forgejo webhook and branch protection for throwaway-host."
    )
    parser.add_argument("--repo", required=True, help="Repository slug <owner>/<name>")
    parser.add_argument("--branch", default="main", help="Protected branch name (default: main)")
    parser.add_argument(
        "--webhook-url",
        required=True,
        help="Target webhook URL (e.g. http://workspace-controller.ws-ctrl.svc.cluster.local:8080/webhooks/git)",
    )
    parser.add_argument("--webhook-secret-file", required=True, type=Path)
    parser.add_argument("--token-file", required=True, type=Path)
    parser.add_argument("--status-context", default="workspace")
    parser.add_argument(
        "--extra-status-context",
        action="append",
        default=[],
        help="Additional required commit status context(s) (repeatable or comma-separated, e.g. bind/drift)",
    )
    parser.add_argument("--forgejo-url", default="", help="Direct Forgejo base URL (e.g. https://forgejo:3000)")
    parser.add_argument("--connect-host", default="127.0.0.1")
    parser.add_argument("--connect-port", type=int, default=0)
    parser.add_argument("--sni-host", default="forgejo.git-sys.svc.cluster.local")
    parser.add_argument("--host-header", default="")
    parser.add_argument("--ca-file", type=Path, default=None)
    args = parser.parse_args(argv)

    secret = _read_secret_file(args.webhook_secret_file, "webhook secret file")
    token = _read_secret_file(args.token_file, "Forgejo token file")
    _validate_inputs(
        repo_slug=args.repo,
        branch=args.branch,
        webhook_url=args.webhook_url,
        status_context=args.status_context,
        secret=secret,
        token=token,
    )

    if args.forgejo_url:
        parsed = urllib.parse.urlsplit(args.forgejo_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError(f"invalid --forgejo-url: {args.forgejo_url!r}")
        scheme = parsed.scheme
        connect_host = parsed.hostname
        connect_port = parsed.port or (443 if scheme == "https" else 80)
        sni_host = parsed.hostname
        host_header = parsed.netloc
    else:
        if not (1 <= args.connect_port <= 65535):
            raise ValueError("provide --forgejo-url or --connect-port in 1..=65535")
        scheme = "https"
        connect_host = args.connect_host
        connect_port = args.connect_port
        sni_host = args.sni_host
        host_header = args.host_header or f"{args.sni_host}:3000"

    client = ForgejoClient(
        connect_host=connect_host,
        connect_port=connect_port,
        sni_host=sni_host,
        host_header=host_header,
        scheme=scheme,
        token=token,
        ca_file=args.ca_file,
    )
    hook_action = reconcile_webhook(
        client,
        repo_slug=args.repo,
        webhook_url=args.webhook_url,
        secret=secret,
    )
    extra_contexts: list[str] = []
    for raw_spec in args.extra_status_context:
        for tok in raw_spec.split(","):
            ctx = tok.strip()
            if ctx and ctx not in extra_contexts:
                extra_contexts.append(ctx)

    bp_action = reconcile_branch_protection(
        client,
        repo_slug=args.repo,
        branch=args.branch,
        status_context=args.status_context,
        extra_status_contexts=extra_contexts,
    )
    all_contexts = build_branch_protection_payload(
        branch=args.branch,
        status_context=args.status_context,
        extra_status_contexts=extra_contexts,
    )["status_check_contexts"]
    print(
        f"forgejo {args.repo}: webhook {hook_action} ({args.webhook_url}), "
        f"branch protection {bp_action} ({args.branch}: {', '.join(all_contexts)})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
