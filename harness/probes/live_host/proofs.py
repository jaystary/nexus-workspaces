# Feature: WS8a, WS8b
"""The three live proofs against the probe's installation on the host (`stack.Stack`)."""

from __future__ import annotations

import base64
import json
import time
from typing import Any, Callable

import yaml

from harness.probes.e2e_kernel.kernel_client import (
    CONSENT_ROLE,
    REVIEWER_SUBJECT,
    STARTER_SUBJECT,
    capability_version_digest,
    subject_answer_digest,
)
from harness.probes.e2e_kernel.models import CheckRecord
from harness.probes.e2e_kernel.sandbox import build_synthetic_stream_doc
from harness.probes.live_host.stack import Stack, kubectl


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


# The rows of the node input #20 goes through: (call, subject) as `calls` names them.
WS8B_ROWS = (
    ("stream-open", "controller"),
    ("stream-quiesce", "controller"),
    ("stream-resume", "controller"),
    ("holds", REVIEWER_SUBJECT),
)


def prove_ws8b(stack: Stack) -> list[CheckRecord]:
    """#20: a run with an open consent Hold in the vCluster Stream, quiesce through the controller's
    reconciler, resume, and the same Hold answered by a reviewer."""
    kernel, pki, h = stack.kernel, stack.pki, stack.host
    assert kernel is not None and stack.vc is not None
    checks: list[CheckRecord] = []
    ctrl = pki.controller_svid_id
    rows = {(c["call"], c["subject"]) for c in stack.node_input.get("calls", [])}
    named = [f"{call}:{subject}" for call, subject in WS8B_ROWS if (call, ctrl if subject == "controller" else subject) in rows]
    nodes = stack.vc.vkubectl("get", "nodes", "-o", "name")
    checks.append(
        CheckRecord(
            "ws8b_vcluster_stream_answers",
            nodes.returncode == 0 and bool(nodes.stdout.strip()),
            f"vCluster vc-{h.stream} in {h.stream_namespace}: nodes={nodes.stdout.split()} rows={named}",
        )
    )
    starter = pki.sign_oidc_jwt(sub=STARTER_SUBJECT, roles=[CONSENT_ROLE], human=True)
    reviewer = pki.sign_oidc_jwt(sub=REVIEWER_SUBJECT, roles=[CONSENT_ROLE], human=True)

    def stream_open() -> dict[str, Any]:
        so = kernel.request("POST", "/v1/stream-open", body={"factory": h.factory, "stream": h.stream},
                            client_cert=pki.controller_cert_path, client_key=pki.controller_key_path)
        return (so.body_json or {}) if so.status == 200 else {}

    def open_hold(chain: str) -> dict[str, Any] | None:
        hr = kernel.request("POST", "/v1/holds", body={"factory": h.factory}, bearer_token=reviewer)
        return next((x for x in (hr.body_json or {}).get("holds") or [] if x.get("run") == chain), None) if hr.status == 200 else None

    begin = kernel.request(
        "POST",
        "/v1/begin",
        body={"factory": h.factory, "stream": h.stream, "run": "r-live-hold", "capability_version": capability_version_digest(), "input": {"case": "live-hold"}},
        bearer_token=starter,
    )
    chain = str((begin.body_json or {}).get("chain", ""))
    held = _wait(lambda: chain and open_hold(chain), 20.0)
    held_id = str((held or {}).get("hold", ""))
    checks.append(CheckRecord("ws8b_run_with_open_consent_hold", begin.status == 200 and bool(held_id), f"begin={begin.status} chain={chain} hold={held_id}"))

    lifecycle = f"{h.label_prefix}/lifecycle"
    kubectl("label", "namespace", h.stream_namespace, f"{lifecycle}=draining", "--overwrite")
    quiesced = _wait(lambda: (d := stream_open()).get("quiesced") is True and held_id in {x.get("hold") for x in d.get("holds") or []} and d, 90.0)
    checks.append(
        CheckRecord(
            "ws8b_controller_reconciler_quiesces_stream_with_open_hold",
            bool(held_id) and quiesced is not None,
            f"{lifecycle}=draining on {h.stream_namespace}; stream-open={json.dumps(quiesced or stream_open())[:240]}",
        )
    )
    kubectl("label", "namespace", h.stream_namespace, f"{lifecycle}=active", "--overwrite")
    resumed = _wait(lambda: stream_open().get("quiesced") is False, 90.0)
    after = open_hold(chain) if chain else None
    checks.append(
        CheckRecord(
            "ws8b_controller_reconciler_resumes_and_hold_stays",
            bool(quiesced) and bool(resumed) and after is not None and str(after.get("hold")) == held_id,
            f"resumed={bool(resumed)} hold_after={(after or {}).get('hold')} revision_unchanged={(after or {}).get('revision') == (held or {}).get('revision')}",
        )
    )
    answer = 0
    if after is not None:
        answer = kernel.request(
            "POST",
            "/v1/answer",
            body={"hold": held_id, "key": f"{held_id}/{REVIEWER_SUBJECT}", "digest": subject_answer_digest(REVIEWER_SUBJECT),
                  "revision": str(after["revision"]), "choice": "verweigert"},
            bearer_token=reviewer,
        ).status
    ended = _wait(lambda: (d := stream_open()) and chain not in (d.get("runs") or []) and held_id not in {x.get("hold") for x in d.get("holds") or []}, 30.0)
    checks.append(CheckRecord("ws8b_same_hold_answered_by_reviewer_and_run_ends", answer == 200 and bool(ended), f"answer={answer} run_ended={bool(ended)}"))
    return checks

