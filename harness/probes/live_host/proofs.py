# Feature: WS8a
"""The three live proofs against the probe's installation on the host (`stack.Stack`)."""

from __future__ import annotations

import base64
import json
import time
from typing import Any, Callable

import yaml

from harness.probes.e2e_kernel.models import CheckRecord
from harness.probes.e2e_kernel.sandbox import build_synthetic_stream_doc
from harness.probes.live_host.stack import Stack


def _wait(pred: Callable[[], Any], seconds: float, every: float = 1.0) -> Any:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        got = pred()
        if got:
            return got
        time.sleep(every)
    return None


def _jwt_claims(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    pad = "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(parts[1] + pad))


def prove_ws8a(stack: Stack) -> list[CheckRecord]:
    """#19: Forgejo's webhook reaches the controller's Service, the Gate runs through the kernel, the
    commit status appears, branch protection refuses the merge without approval and allows it after."""
    forge, h = stack.forge, stack.host
    assert forge is not None
    author, reviewer, controller_user, ci_user = stack.users
    slug = stack.repo_slug
    checks: list[CheckRecord] = []
    claims = _jwt_claims(stack.forge_token)
    lifetime = int(claims.get("exp", 0)) - int(claims.get("iat", 0))
    checks.append(
        CheckRecord(
            "ws8a_forge_token_is_a_sign_in_token_of_at_most_900s",
            bool(claims) and 0 < lifetime <= 900,
            f"jwt={bool(claims)} exp-iat={lifetime}s (OAuth2 authorization-code flow of {controller_user})",
        )
    )
    changed = dict(stack.base_decl)
    path = f"streams/{h.stream}.yaml"
    changed[path] = yaml.safe_dump(
        build_synthetic_stream_doc(stream_name=h.stream, lifecycle="active", size="medium", uses_kernel=True), sort_keys=False
    )
    head = forge.push(branch="resize", files=changed, user=author, base="main")
    ci_status, _ = forge.api("POST", f"/repos/{slug}/statuses/{head}", {"state": "success", "context": "ci"}, user=ci_user)
    number = forge.open_pr("resize", user=author)
    refused = forge.wait_for_status(head, "workspace/gate", ("failure", "error"), timeout_seconds=120.0)
    checked = forge.wait_for_status(head, "workspace/check", ("success",), timeout_seconds=10.0)
    checks.append(
        CheckRecord(
            "ws8a_webhook_reaches_controller_service_and_gate_refuses_without_approval",
            ci_status == 201
            and checked is not None
            and refused is not None
            and refused.get("status") == "failure"
            and "at least one peer approval is required" in str(refused.get("description"))
            and (refused.get("creator") or {}).get("login") == controller_user,
            f"pr={number} ci={ci_status} check={(checked or {}).get('status')} gate={(refused or {}).get('status')}: "
            f"{str((refused or {}).get('description'))[:160]}",
        )
    )
    blocked_status, blocked_msg = forge.merge(number, user=author)
    checks.append(
        CheckRecord(
            "ws8a_branch_protection_refuses_merge_without_gate",
            blocked_status == 405 and "status check" in blocked_msg,
            f"merge={blocked_status} {blocked_msg[:120]}",
        )
    )
    review_status, _ = forge.api("POST", f"/repos/{slug}/pulls/{number}/reviews", {"event": "APPROVED", "body": "live"}, user=reviewer)
    opened = forge.wait_for_status(head, "workspace/gate", ("success",), timeout_seconds=120.0)
    checks.append(
        CheckRecord(
            "ws8a_approval_webhook_reruns_kernel_gate_open",
            review_status == 200
            and opened is not None
            and "risk class 2" in str(opened.get("description"))
            and (opened.get("creator") or {}).get("login") == controller_user,
            f"review={review_status} gate={(opened or {}).get('status')}: {str((opened or {}).get('description'))[:160]}",
        )
    )
    merged_status, merged_msg = forge.merge(number, user=author)
    _, pr_doc = forge.api("GET", f"/repos/{slug}/pulls/{number}")
    raw_status, raw_main = forge.api("GET", f"/repos/{slug}/raw/{path}?ref=main")
    checks.append(
        CheckRecord(
            "ws8a_merge_allowed_after_gate_success",
            merged_status == 200 and (pr_doc or {}).get("merged") is True and raw_status == 200 and str(raw_main) == changed[path],
            f"merge={merged_status} {merged_msg[:80]} merged={(pr_doc or {}).get('merged')} main_has_change={str(raw_main) == changed[path]}",
        )
    )
    return checks

