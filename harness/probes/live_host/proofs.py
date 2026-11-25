# Feature: WS8a, WS8b, WS8c
"""The three live proofs against the probe's installation on the host (`stack.Stack`)."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from decimal import ROUND_CEILING, Decimal
import json
import time
from typing import Any, Callable
import urllib.parse
import urllib.request

import yaml

from harness.probes.e2e_kernel.kernel_client import (
    CONSENT_ROLE,
    OPERATOR_SUBJECT,
    REVIEWER_SUBJECT,
    STARTER_SUBJECT,
    capability_version_digest,
    subject_answer_digest,
)
from harness.probes.e2e_kernel.models import CheckRecord
from harness.probes.e2e_kernel.sandbox import build_synthetic_stream_doc
from harness.probes.live_host.stack import Forward, Stack, kubectl

MIB = 1_048_576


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


def _stream_files(stack: Stack, lifecycle: str) -> dict[str, str]:
    """The declarations with the probe's Stream resized to `medium` and at `lifecycle`."""
    h = stack.host
    files = dict(stack.base_decl)
    files[f"streams/{h.stream}.yaml"] = yaml.safe_dump(
        build_synthetic_stream_doc(
            stream_name=h.stream, lifecycle=lifecycle, size="medium", uses_kernel=True, board_item=stack.board_item
        ),
        sort_keys=False,
    )
    return files


def _lifecycle_pr(stack: Stack, branch: str, lifecycle: str) -> tuple[str, int, int]:
    """A pull request that sets the Stream to `lifecycle`, with green CI and a peer approval: head, number,
    and the status of the approval."""
    forge = stack.forge
    assert forge is not None
    author, reviewer, _, ci_user = stack.users
    head = forge.push(branch=branch, files=_stream_files(stack, lifecycle), user=author, base="main")
    forge.api("POST", f"/repos/{stack.repo_slug}/statuses/{head}", {"state": "success", "context": "ci"}, user=ci_user)
    number = forge.open_pr(branch, user=author)
    review, _ = forge.api("POST", f"/repos/{stack.repo_slug}/pulls/{number}/reviews", {"event": "APPROVED", "body": "live"}, user=reviewer)
    return head, number, review


def _settled_gate(stack: Stack, head: str, state: str, seconds: float = 120.0) -> dict[str, Any] | None:
    """The newest `workspace/gate` status of `head` once it is `state` and no newer one came for 5 s: every
    webhook (opened, approved) starts a Gate run, which first writes `pending`, and a merge in between is
    refused by branch protection."""
    forge = stack.forge
    assert forge is not None
    last: dict[str, Any] = {}

    def settled() -> dict[str, Any] | None:
        status, doc = forge.api("GET", f"/repos/{stack.repo_slug}/commits/{head}/statuses?page=1&limit=50")
        gates = [s for s in doc if s.get("context") == "workspace/gate"] if status == 200 and isinstance(doc, list) else []
        newest = max(gates, key=lambda s: int(s.get("id", 0)), default={})
        stable = newest.get("status") == state and newest.get("id") == last.get("id")
        last.clear()
        last.update(newest)
        return newest if stable else None

    return _wait(settled, seconds, every=5.0)


def prove_ws8a(stack: Stack, checks: list[CheckRecord]) -> None:
    """#19: Forgejo's webhook reaches the controller's Service, the Gate runs through the kernel, the
    commit status appears, branch protection refuses the merge without approval and allows it after."""
    forge, h = stack.forge, stack.host
    assert forge is not None
    author, reviewer, controller_user, ci_user = stack.users
    slug = stack.repo_slug
    claims = _jwt_claims(stack.forge_token)
    lifetime = int(claims.get("exp", 0)) - int(claims.get("iat", 0))
    left = int(claims.get("exp", 0)) - int(time.time())
    # The token is the controller user's (Forgejo says whose it is), it is what the controller holds, and
    # that user has no personal access token: the statuses below, written by that user, used this token.
    me_status, me = forge.api("GET", "/user", bearer=stack.forge_token)
    pats_status, pats = forge.api("GET", f"/users/{controller_user}/tokens", user=controller_user)
    mounted = base64.b64decode(kubectl("-n", h.namespace, "get", "secret", "controller-forge", "-o", "jsonpath={.data.token}")).decode()
    checks.append(
        CheckRecord(
            "ws8a_forge_token_is_a_sign_in_token_of_at_most_900s",
            bool(claims) and 0 < lifetime <= 900 and left > 0
            and me_status == 200 and (me or {}).get("login") == controller_user
            and mounted == stack.forge_token
            and pats_status == 200 and not pats,
            f"jwt={bool(claims)} exp-iat={lifetime}s expires_in={left}s user_call={me_status} login={(me or {}).get('login')} "
            f"mounted_in_controller={mounted == stack.forge_token} personal_tokens={pats_status}:{len(pats) if isinstance(pats, list) else pats}",
        )
    )
    changed = _stream_files(stack, "active")
    path = f"streams/{h.stream}.yaml"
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


# The rows of the node input #20 goes through: (call, subject) as `calls` names them.
WS8B_ROWS = (
    ("stream-open", "controller"),
    ("stream-quiesce", "controller"),
    ("stream-resume", "controller"),
    ("holds", REVIEWER_SUBJECT),
)


def prove_ws8b(stack: Stack, checks: list[CheckRecord]) -> None:
    """#20 (W34): a run with an open consent Hold; the merge to `draining` and the controller's reconciler
    quiesce the Stream, `begin` is refused; the Gate refuses `draining -> sleeping` while the Hold is open;
    resume keeps the same Hold, which a reviewer answers; drained again, the Gate admits `sleeping`; the
    merge back to `active` resumes the Stream and `begin` runs again. The lifecycle reconciler is off in
    the probe: it sets the namespace label that reconciler would write."""
    kernel, pki, h, forge = stack.kernel, stack.pki, stack.host, stack.forge
    assert kernel is not None and stack.vc is not None and forge is not None
    author, reviewer_user = stack.users[0], stack.users[1]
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
    lifecycle = f"{h.label_prefix}/lifecycle"

    def label(value: str) -> None:
        kubectl("label", "namespace", h.stream_namespace, f"{lifecycle}={value}", "--overwrite")

    def stream_open() -> dict[str, Any]:
        so = kernel.request("POST", "/v1/stream-open", body={"factory": h.factory, "stream": h.stream},
                            client_cert=pki.controller_cert_path, client_key=pki.controller_key_path)
        return (so.body_json or {}) if so.status == 200 else {}

    def open_hold(chain: str) -> dict[str, Any] | None:
        hr = kernel.request("POST", "/v1/holds", body={"factory": h.factory}, bearer_token=reviewer)
        return next((x for x in (hr.body_json or {}).get("holds") or [] if x.get("run") == chain), None) if hr.status == 200 else None

    def begin(run: str) -> Any:
        return kernel.request(
            "POST",
            "/v1/begin",
            body={"factory": h.factory, "stream": h.stream, "run": run, "capability_version": capability_version_digest(), "input": {"case": run}},
            bearer_token=starter,
        )

    def merged(head: str, number: int) -> tuple[dict[str, Any] | None, int, str]:
        gate = _settled_gate(stack, head, "success")
        status, msg = forge.merge(number, user=author)
        return gate, status, msg

    started = begin("r-live-hold")
    chain = str((started.body_json or {}).get("chain", ""))
    held = _wait(lambda: chain and open_hold(chain), 20.0)
    held_id = str((held or {}).get("hold", ""))
    checks.append(CheckRecord("ws8b_run_with_open_consent_hold", started.status == 200 and bool(held_id), f"begin={started.status} chain={chain} hold={held_id}"))

    d_head, d_pr, d_review = _lifecycle_pr(stack, "drain", "draining")
    d_gate, d_merge, d_msg = merged(d_head, d_pr)
    checks.append(
        CheckRecord(
            "ws8b_pr_to_draining_passes_gate_and_merges",
            d_review == 200 and d_gate is not None and d_merge == 200,
            f"pr={d_pr} review={d_review} gate={(d_gate or {}).get('status')} merge={d_merge} {d_msg[:80]}",
        )
    )
    label("draining")
    quiesced = _wait(lambda: (d := stream_open()).get("quiesced") is True and held_id in {x.get("hold") for x in d.get("holds") or []} and d, 90.0)
    checks.append(
        CheckRecord(
            "ws8b_controller_reconciler_quiesces_stream_with_open_hold",
            bool(held_id) and quiesced is not None,
            f"{lifecycle}=draining on {h.stream_namespace}; stream-open={json.dumps(quiesced or stream_open())[:240]}",
        )
    )
    blocked = begin("r-live-blocked")
    checks.append(
        CheckRecord(
            "ws8b_begin_refused_while_quiesced",
            blocked.status == 403 and (blocked.body_json or {}).get("refused") == "begin-stream-quiesced",
            f"begin={blocked.status} {blocked.body_text[:160]}",
        )
    )
    s_head, s_pr, s_review = _lifecycle_pr(stack, "sleep", "sleeping")
    s_refused = forge.wait_for_status(s_head, "workspace/gate", ("failure", "error"), timeout_seconds=120.0)
    during = stream_open()
    s_blocked, s_msg = forge.merge(s_pr, user=author)
    checks.append(
        CheckRecord(
            "ws8b_gate_refuses_sleep_while_hold_open",
            s_review == 200
            and s_refused is not None
            and "quiesce" in str(s_refused.get("description"))
            and during.get("quiesced") is True
            and held_id in {x.get("hold") for x in during.get("holds") or []}
            and s_blocked == 405,
            f"pr={s_pr} gate={(s_refused or {}).get('status')}: {str((s_refused or {}).get('description'))[:120]} "
            f"quiesced={during.get('quiesced')} holds={len(during.get('holds') or [])} merge={s_blocked}",
        )
    )

    label("active")
    resumed = _wait(lambda: stream_open().get("quiesced") is False, 90.0)
    after = open_hold(chain) if chain else None
    same_revision = after is not None and after.get("revision") is not None and after.get("revision") == (held or {}).get("revision")
    checks.append(
        CheckRecord(
            "ws8b_controller_reconciler_resumes_and_hold_stays",
            bool(quiesced) and bool(resumed) and after is not None and str(after.get("hold")) == held_id and same_revision,
            f"resumed={bool(resumed)} hold_after={(after or {}).get('hold')} revision_unchanged={same_revision}",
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

    label("draining")
    drained = _wait(lambda: (d := stream_open()).get("quiesced") is True and not d.get("runs") and not d.get("holds") and not d.get("timers") and d, 90.0)
    # A second approval is the event that runs the Gate again on the unchanged head.
    again, _ = forge.api("POST", f"/repos/{stack.repo_slug}/pulls/{s_pr}/reviews", {"event": "APPROVED", "body": "live, Hold answered"}, user=reviewer_user)
    s_gate, s_merge, s_msg = merged(s_head, s_pr)
    checks.append(
        CheckRecord(
            "ws8b_gate_admits_sleep_after_hold_answered",
            drained is not None and again == 200 and s_gate is not None and s_merge == 200,
            f"drained={json.dumps(drained or stream_open())[:160]} review={again} gate={(s_gate or {}).get('status')} merge={s_merge} {s_msg[:80]}",
        )
    )
    label("sleeping")

    w_head, w_pr, w_review = _lifecycle_pr(stack, "wake", "active")
    w_gate, w_merge, w_msg = merged(w_head, w_pr)
    label("active")
    woke = _wait(lambda: stream_open().get("quiesced") is False, 90.0)
    again_begin = begin("r-live-again")
    checks.append(
        CheckRecord(
            "ws8b_pr_to_active_merges_resumes_and_begin_runs",
            w_review == 200 and w_gate is not None and w_merge == 200 and bool(woke) and again_begin.status == 200,
            f"pr={w_pr} gate={(w_gate or {}).get('status')} merge={w_merge} {w_msg[:60]} resumed={bool(woke)} begin={again_begin.status}",
        )
    )


def _prom(port: int, query: str, at: int) -> list[dict[str, Any]]:
    url = f"http://127.0.0.1:{port}/api/v1/query?" + urllib.parse.urlencode({"query": query, "time": str(at)})
    with urllib.request.urlopen(url, timeout=30) as resp:
        doc = json.loads(resp.read())
    if doc.get("status") != "success":
        raise RuntimeError(f"Prometheus refused {query[:60]}: {doc}")
    return list(doc["data"]["result"])


def _ceil(value: Decimal) -> int:
    return int(value.to_integral_value(rounding=ROUND_CEILING))


def expected_usage(port: int, namespace: str, hour_end: int) -> tuple[int, int, dict[str, tuple[int, int]]]:
    """The CPU (mcpu-s) and memory (MiB-s) of `namespace` in the hour ending at `hour_end`, from the
    queries and the rounding of the controller's metering (SPEC.md section 8.3), per pod and summed."""
    sel = f'namespace="{namespace}",pod!="",container!="",container!="POD"'
    cpu = _prom(port, f"sum by (pod) (increase(container_cpu_usage_seconds_total{{{sel}}}[1h]))", hour_end)
    mem = _prom(port, f"sum by (pod) (sum_over_time((sum by (pod) (container_memory_working_set_bytes{{{sel}}}))[1h:60s])) * 60", hour_end)
    pods: dict[str, tuple[int, int]] = {}
    for item in cpu:
        pod = item["metric"]["pod"]
        pods[pod] = (_ceil(Decimal(item["value"][1]) * 1000), pods.get(pod, (0, 0))[1])
    for item in mem:
        pod = item["metric"]["pod"]
        pods[pod] = (pods.get(pod, (0, 0))[0], -(-_ceil(Decimal(item["value"][1])) // MIB))
    return sum(c for c, _ in pods.values()), sum(m for _, m in pods.values()), pods


def prove_ws8c(stack: Stack, checks: list[CheckRecord], *, settle_secs: int, poll_secs: int) -> None:
    """#21: the CPU and memory series of the Task-labelled pod in the base's Prometheus, and the
    controller's usage records at the kernel for every finished UTC hour of the Stream, equal to those
    series. The kernel gives the probe the balance of the Task, not the records: their keys are computed."""
    kernel, pki, h = stack.kernel, stack.pki, stack.host
    assert kernel is not None
    first_hour = int(stack.stream_created) // 3600 * 3600
    # The hour the Task pod runs in for two scrape intervals at least *(Vorschlag: 180 s)*.
    last_hour = int(stack.task_started + 180) // 3600 * 3600
    hour_end = last_hour + 3600
    ends = list(range(first_hour + 3600, hour_end + 1, 3600))
    keys = [f"host-usage.{h.factory}.{h.stream}.{datetime.fromtimestamp(end - 3600, timezone.utc):%Y-%m-%dT%H}Z" for end in ends]
    task = f"betrieb/{h.stream}"
    operator = lambda: pki.sign_oidc_jwt(sub=OPERATOR_SUBJECT, roles=["operator"])  # noqa: E731
    deadline = hour_end + settle_secs + 2 * poll_secs + 120
    print(f"[live-host] #21 waits for the end of {keys[-1]} and the controller's pass (until {datetime.fromtimestamp(deadline, timezone.utc):%H:%M:%S}Z)", flush=True)
    time.sleep(max(0.0, hour_end + settle_secs - time.time()))

    prom = Forward(str(h.prometheus["namespace"]), f"svc/{h.prometheus['service']}", int(h.prometheus["port"]))
    seen: dict[str, Any] = {}
    try:
        def booked() -> bool:
            # Prometheus is read again with every reading of the balance, so the sums the balance is held
            # against are those after the controller's pass, whatever the two clocks say.
            sums = [expected_usage(prom.port, h.stream_namespace, end) for end in ends]
            bud = kernel.request("POST", "/v1/budgets", body={"factory": h.factory, "stream": h.stream, "task": task}, bearer_token=operator())
            bal = ((bud.body_json or {}).get("balance") or {}) if bud.status == 200 else {}
            seen.update(sums=sums, cpu=sum(s[0] for s in sums), mem=sum(s[1] for s in sums), balance=bal, status=bud.status)
            return bool(bal) and int(bal.get("host_cpu", -1)) == seen["cpu"] and int(bal.get("host_mem", -1)) == seen["mem"]

        balanced = _wait(booked, max(1.0, deadline - time.time()), every=10.0)
        last = seen["sums"][-1][2]
        task_pods = [p for p in last if p.startswith("task-x-default")]
        labels = _prom(prom.port, f'max_over_time(kube_pod_labels{{namespace="{h.stream_namespace}",pod!=""}}[1h])', hour_end)
        task_label = "label_" + "".join(c if c.isalnum() else "_" for c in f"{h.label_prefix}/task")
        labelled = sorted({i["metric"]["pod"] for i in labels if i["metric"].get(task_label) == "betrieb"})
        task_cpu_mem = [last[p] for p in task_pods]
        checks.append(
            CheckRecord(
                "ws8c_task_pod_cpu_and_memory_series_in_base_prometheus",
                bool(task_pods) and all(c > 0 and m > 0 for c, m in task_cpu_mem) and set(task_pods) <= set(labelled),
                f"hour={keys[-1]} task_pods={task_pods} mcpu-s,MiB-s={task_cpu_mem} labelled={labelled} pods_in_stream={len(last)}",
            )
        )
        per_hour = {k: (s[0], s[1]) for k, s in zip(keys, seen["sums"])}
        checks.append(
            CheckRecord(
                "ws8c_usage_record_of_finished_hour_appended_at_kernel",
                bool(balanced),
                f"task={task} hours (key: mcpu-s, MiB-s)={per_hour} expected host_cpu={seen['cpu']} host_mem={seen['mem']} "
                f"budgets={seen['status']} balance={json.dumps(seen['balance'])[:160]}",
            )
        )
    finally:
        prom.close()
