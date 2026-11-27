# Feature: WS-COST-6
"""Compare the pinned ledger producer and workspace consumer offline."""

import argparse
import collections
import copy
import importlib
import json
import math
import random
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from fractions import Fraction
from pathlib import Path
from urllib.parse import urlsplit

import yaml


ROOT = Path(__file__).resolve().parents[1]
PRODUCER = "8fedd7280e53064070d22547d25ef4b8bc4a6a2d"
TEMPLATE = ROOT / "fixtures/standalone"
IDENTITY = yaml.safe_load((TEMPLATE / "installation.yaml").read_text(encoding="utf-8"))["installation"]
BOARD = urlsplit(IDENTITY["git"]["declarationRepo"]).path.strip("/").removesuffix(".git")
INSTALLATION = IDENTITY["name"]
FOREIGN_INSTALLATION = f"{INSTALLATION}-other"
EPICS = {}
for stream_file in sorted((TEMPLATE / "streams").glob("*.yaml")):
    stream = yaml.safe_load(stream_file.read_text(encoding="utf-8"))["stream"]
    EPICS[stream["boardItem"]] = stream["name"]
SORTED_EPICS = sorted(EPICS)
if len(SORTED_EPICS) < 2:
    raise RuntimeError(f"fixture {TEMPLATE} must declare at least two streams")
FIRST_EPIC, SECOND_EPIC = SORTED_EPICS[0], SORTED_EPICS[1]
KINDS = ("compute", "volumes", "snapshots", "model")
NOVEMBER = "2026-11"
CHECKED = "2026-11-30T23:59:59Z"
MAX_SAFE_BUDGET_CENTS = (1 << 53) - 1
I64_MIN = -(1 << 63)
I64_MAX = (1 << 63) - 1
VALID_APPROVAL = {
    "requestedBy": "acct-alpha",
    "approvedBy": "acct-beta",
    "approvedAt": "2026-11-30",
    "reason": "expand monthly allocation",
}


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def parse_utc(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)


def utc_epoch_secs(ts):
    return int(parse_utc(ts).replace(microsecond=0).timestamp())


def utc_month(ts):
    return parse_utc(ts).strftime("%Y-%m")


def previous_utc_month(month):
    year, num = int(month[:4]), int(month[5:7])
    return f"{year - 1:04d}-12" if num == 1 else f"{year:04d}-{num - 1:02d}"


def fits_i64(value):
    return I64_MIN <= value <= I64_MAX


def unpack_row(row):
    if len(row) == 4:
        day, item, kind, mills = row
        return day, item, kind, mills, EPICS[item]
    if len(row) == 5:
        return row
    raise ValueError(f"expected 4- or 5-tuple row, got {len(row)} fields")


def epic_alloc_keys(sample):
    raw = sample.get("allocationKeys") or {}
    return {item: raw.get(item, raw.get(str(item), "alloc-shared")) for item in SORTED_EPICS}


def alloc_caps(sample):
    if sample.get("allocations") is not None:
        return dict(sample["allocations"])
    if sample.get("shared") is not None:
        return {"alloc-shared": sample["shared"]}
    return {}


def resolve_producer_rev(repo, rev):
    return subprocess.check_output(
        ["git", "-C", str(repo), "rev-parse", "--verify", f"{rev}^{{commit}}"],
        text=True,
    ).strip()


def read_producer(repo, dest, producer_sha=PRODUCER):
    dest.mkdir()
    for name in ("publish.py", "cloud_run.py", "bezug.py"):
        contents = subprocess.check_output(["git", "-C", str(repo), "show", f"{producer_sha}:ledger/{name}"])
        (dest / name).write_bytes(contents)
    sys.path.insert(0, str(dest))
    try:
        for mod_name in ("publish", "cloud_run", "bezug"):
            sys.modules.pop(mod_name, None)
        publisher = importlib.import_module("publish")
    finally:
        if str(dest) in sys.path:
            sys.path.remove(str(dest))
    publisher.ledger.configure({
        "installation": INSTALLATION, "factory": IDENTITY["factory"], "account": "0" * 12,
        "region": "eu-central-1", "natTyp": "t4g.nano", "deklaration": "local-fixture", "zeitplan": "daily",
    })
    return publisher


def case(case_id, rows=(), **overrides):
    sample = {
        "id": case_id,
        "rows": list(rows),
        "month": NOVEMBER,
        "asOf": None,
        "checkedAt": CHECKED,
        "now": CHECKED,
        "currency": "USD",
        "budgetsCurrency": None,
        "provisional": True,
        "cap": 10000,
        "shared": None,
        "allocationKeys": None,
        "allocations": None,
        "thresholds": None,
        "refused": [],
        "unreferencedRefused": [],
        "receiver": INSTALLATION,
        "missingSnapshot": False,
        "priorSuspended": None,
    }
    sample.update(overrides)
    return sample


def scenarios(seed, count):
    # Amounts in source rows are signed thousandths of one US dollar, before rounding.
    # Completed-day rows strictly precede the snapshot's UTC asOf date (day < asOf[:10]).
    e1, e2 = FIRST_EPIC, SECOND_EPIC
    prior_nov = {"month": NOVEMBER, "epicCapCents": 10000, "allocationCapCents": None}

    for cents in (7999, 8000, 9999, 10000):
        yield case(f"threshold-{cents}", [(29, e1, "compute", cents * 10)])
    custom_th = {"warnPercent": 60, "suspendPercent": 90}
    for cents in (5999, 6000, 8999, 9000):
        yield case(f"custom-threshold-{cents}", [(29, e1, "compute", cents * 10)], thresholds=custom_th)

    yield case("shared-warning", [(29, e1, "compute", 39000), (29, e2, "volumes", 41000)], shared=10000)
    yield case("shared-suspension", [(29, e1, "compute", 51000), (29, e2, "snapshots", 49000)], shared=10000)
    yield case(
        "distinct-alloc-spend-isolated",
        [(29, e1, "compute", 50000), (29, e2, "volumes", 90000)],
        allocationKeys={e1: "alloc-a", e2: "alloc-b"},
        allocations={"alloc-a": 8000, "alloc-b": 20000},
    )
    yield case(
        "distinct-alloc-refusal-isolated",
        [(29, e1, "compute", 10000)],
        refused=[(29, e2, 1)],
        allocationKeys={e1: "alloc-a", e2: "alloc-b"},
        allocations={"alloc-a": 9000, "alloc-b": 9000},
    )

    yield case("subcent-daily-zero", [(28, e1, "compute", 4), (29, e1, "compute", 4)])
    yield case(
        "multi-workspace-subcent",
        [(29, e1, "compute", 4, f"{EPICS[e1]}-a"), (29, e1, "compute", 4, f"{EPICS[e1]}-b")],
    )
    yield case("credit-and-ties", [(28, e1, "model", 5), (29, e1, "volumes", -15)])
    yield case("net-credit-clamped", [(29, e1, "volumes", -500)])
    yield case("exchange-and-credits", [(28, e1, "model", 130), (29, e2, "snapshots", -13)], currency="EUR")
    yield case("provisional-final", [(29, e1, "compute", 25000)], provisional=False)

    yield case("refused-one", [(29, e2, "compute", 1000)], refused=[(29, e1, 2)])
    yield case("refused-shared", [(29, e2, "snapshots", 12000)], shared=11000, refused=[(29, e1, 1)])
    yield case("refused-suspended", [(29, e1, "compute", 103000)], refused=[(29, e1, 1)])
    yield case("refused-unreferenced", [(29, e1, "compute", 1000)], unreferencedRefused=[(29, 2)])

    yield case("month-turn", [(29, e1, "model", 110000)], now="2026-12-01T00:00:00Z")
    yield case(
        "month-turn-after-refusal",
        [(29, e1, "compute", 1000)],
        shared=12000,
        refused=[(29, e2, 1)],
        now="2026-12-01T00:00:00Z",
    )
    yield case(
        "month-turn-prior-suspended-lifts",
        [(29, e1, "compute", 110000)],
        now="2026-12-01T00:00:00Z",
        priorSuspended=prior_nov,
    )
    yield case(
        "offset-same-utc-month",
        [(29, e1, "compute", 100000)],
        checkedAt="2026-11-30T23:00:00Z",
        now="2026-12-01T00:30:00+01:00",
    )
    yield case(
        "offset-next-utc-month",
        [(29, e1, "compute", 100000)],
        checkedAt="2026-11-30T23:00:00Z",
        now="2026-11-30T23:30:00-01:00",
    )
    yield case(
        "year-turn",
        [(30, e1, "compute", 120000)],
        month="2026-12",
        checkedAt="2026-12-31T23:59:59Z",
        now="2027-01-01T00:00:00Z",
    )
    yield case("empty-new-month", month="2026-12", checkedAt="2026-12-01T00:00:00Z", now="2026-12-01T00:00:01Z")

    yield case(
        "old-asof-fresh-checkedat",
        [(19, e1, "compute", 40000)],
        asOf="2026-11-20T00:00:00Z",
        checkedAt=CHECKED,
        now=CHECKED,
    )
    yield case("fresh-exact-48h", [(27, e1, "volumes", 40000)], checkedAt="2026-11-28T23:59:59Z")
    yield case("stale-snapshot", [(27, e1, "volumes", 40000)], checkedAt="2026-11-28T23:59:58Z")
    yield case(
        "stale-snapshot-prior-suspended",
        [(27, e1, "volumes", 40000)],
        checkedAt="2026-11-28T23:59:58Z",
        now="2026-12-01T00:00:01Z",
        priorSuspended=prior_nov,
    )
    yield case(
        "stale-two-months",
        [(29, e1, "compute", 40000)],
        month="2026-10",
        asOf="2026-10-31T23:59:59Z",
        checkedAt="2026-12-01T00:00:00Z",
        now="2026-12-01T00:00:01Z",
    )
    yield case(
        "stale-two-months-prior-suspended",
        [(29, e1, "compute", 40000)],
        month="2026-10",
        asOf="2026-10-31T23:59:59Z",
        checkedAt="2026-12-01T00:00:00Z",
        now="2026-12-01T00:00:01Z",
        priorSuspended=prior_nov,
    )
    yield case("fresh-exact-skew", [(27, e1, "compute", 10000)], now="2026-11-30T23:54:59Z")
    yield case("future-skew", [(27, e1, "compute", 10000)], now="2026-11-30T23:54:58Z")
    yield case("missing-snapshot", missingSnapshot=True)
    yield case(
        "missing-snapshot-prior-suspended",
        missingSnapshot=True,
        now="2026-12-01T00:00:01Z",
        priorSuspended=prior_nov,
    )
    yield case("other-installation", [(29, e1, "compute", 1000)], receiver=FOREIGN_INSTALLATION)
    yield case(
        "other-installation-prior-suspended",
        [(29, e1, "compute", 1000)],
        receiver=FOREIGN_INSTALLATION,
        now="2026-12-01T00:00:01Z",
        priorSuspended=prior_nov,
    )
    yield case("currency-mismatch", [(29, e1, "compute", 1000)], currency="EUR", budgetsCurrency="USD")

    yield case("max-safe-budget-cap", [(29, e1, "compute", 1000)], cap=MAX_SAFE_BUDGET_CENTS)
    yield case("mtd-i64-max-valid", [(29, e1, "compute", I64_MAX * 10)], cap=MAX_SAFE_BUDGET_CENTS)
    yield case("mtd-i64-overflow-rejected", [(29, e1, "compute", (I64_MAX + 1) * 10)], cap=MAX_SAFE_BUDGET_CENTS)

    yield case("missing-required-epic", missing=e2)
    yield case("raise-lowered-allowed", [(29, e1, "compute", 50000)], baseCap=12000, cap=10000)
    yield case("raise-unchanged-allowed", [(29, e1, "compute", 50000)], baseCap=10000, cap=10000)
    yield case("raise-without-approval", baseCap=9999)
    yield case(
        "raise-self-approval",
        baseCap=9999,
        raiseApproval={
            "requestedBy": "acct-alpha",
            "approvedBy": "acct-alpha",
            "approvedAt": "2026-11-30",
            "reason": "expand monthly allocation",
        },
    )
    yield case(
        "raise-approval-reused",
        baseCap=9999,
        baseRaiseApproval=VALID_APPROVAL,
        raiseApproval=VALID_APPROVAL,
    )
    yield case("raise-approved", [(29, e1, "compute", 50000)], baseCap=9999, raiseApproval=VALID_APPROVAL)
    yield case(
        "shared-raise-without-approval",
        shared=10000,
        baseAllocations={"alloc-shared": 9000},
    )

    rng = random.Random(seed)
    for index in range(count):
        rows = [
            (rng.randrange(1, 30), rng.choice(SORTED_EPICS), rng.choice(KINDS), rng.randrange(-59, 85003))
            for _ in range(rng.randrange(1, 15))
        ]
        distinct = index % 4 == 0
        if distinct:
            alloc_keys = {e1: "alloc-a", e2: "alloc-b"}
            allocs = {"alloc-a": rng.randrange(1, 40000)}
            if index % 8 == 0:
                allocs["alloc-b"] = rng.randrange(1, 40000)
            shared_val = None
        else:
            alloc_keys = None
            allocs = None
            shared_val = rng.choice([None, rng.randrange(1, 40000)])
        yield case(
            f"generated-{seed}-{index}",
            rows,
            cap=rng.randrange(1, 30000),
            shared=shared_val,
            allocationKeys=alloc_keys,
            allocations=allocs,
            currency=rng.choice(["EUR", "USD"]),
            provisional=rng.choice([True, False]),
            refused=[(rng.randrange(1, 30), rng.choice(SORTED_EPICS), 1)] if index % 5 == 0 else [],
            unreferencedRefused=[(rng.randrange(1, 30), 1)] if index % 11 == 0 else [],
        )


def budgets(sample):
    keys = epic_alloc_keys(sample)
    entries = []
    for item in SORTED_EPICS:
        if item != sample.get("missing"):
            entry = {
                "boardRepo": BOARD,
                "boardItem": item,
                "allocationKey": keys[item],
                "monthlyBudgetCents": sample["cap"],
            }
            if sample.get("raiseApproval") is not None:
                entry["raiseApproval"] = copy.deepcopy(sample["raiseApproval"])
            entries.append(entry)
    budget_currency = sample.get("budgetsCurrency") or sample["currency"]
    spec = {
        "singleWriter": "declarations",
        "monthReset": "utc-calendar-month",
        "carryOver": False,
        "currency": budget_currency,
        "epics": entries,
    }
    if sample.get("thresholds") is not None:
        spec["thresholds"] = copy.deepcopy(sample["thresholds"])
    caps = alloc_caps(sample)
    if caps:
        alloc_entries = []
        for key in sorted(caps):
            alloc_entry = {"allocationKey": key, "monthlyBudgetCents": caps[key]}
            if sample.get("allocRaiseApproval") is not None:
                alloc_entry["raiseApproval"] = copy.deepcopy(sample["allocRaiseApproval"])
            alloc_entries.append(alloc_entry)
        spec["allocations"] = alloc_entries
    return {"schema": "workspaces/v1", "budgets": spec}


def produce(sample, publisher):
    if sample.get("missingSnapshot"):
        return [], None
    days = collections.defaultdict(lambda: {"linien": [], "refused": []})
    for raw_row in sample["rows"]:
        day, item, kind, mills, workspace = unpack_row(raw_row)
        date = f"{sample['month']}-{day:02}"
        amount = f"{'-' if mills < 0 else ''}{abs(mills) // 1000}.{abs(mills) % 1000:03}"
        row = {
            "linie": "board-item",
            "board_repo": BOARD,
            "board_item": item,
            "stream": workspace,
            "kosten_art": kind,
            "betrag": amount,
            "waehrung": "USD",
        }
        if kind == "model":
            row.update(model="test-model", input_tokens=3, cached_input_tokens=1, output_tokens=2)
        days[date]["linien"].append(row)
    for day, item, count in sample["refused"]:
        date = f"{sample['month']}-{day:02}"
        days[date]["refused"].append({
            "linie": "board-item",
            "board_repo": BOARD,
            "board_item": item,
            "stream": EPICS[item],
            "model": "unpriced",
            "calls": count,
            "input_tokens": 3,
            "cached_input_tokens": 1,
            "output_tokens": 2,
        })
    for day, count in sample.get("unreferencedRefused", []):
        date = f"{sample['month']}-{day:02}"
        days[date]["refused"].append({
            "linie": "unreferenced",
            "model": "unpriced",
            "calls": count,
            "input_tokens": 3,
            "cached_input_tokens": 1,
            "output_tokens": 2,
        })
    month, currency = sample["month"], sample["currency"]
    provisional = bool(sample.get("provisional", True))
    fx = (
        {"von": "USD", "nach": "EUR", "kurs": 0.875, "datum": "2026-01-01", "quelle": "fixture rate"}
        if currency == "EUR"
        else None
    )
    snapshot = {"billing_month": month, "manifest_sha256": "a" * 64}
    daily = publisher.workspace_cost_statements(days, snapshot, provisional, currency, fx)
    as_of = sample.get("asOf") or sample["checkedAt"]
    mtd = publisher.mtd_epic_spend(
        daily,
        month,
        currency,
        as_of,
        provisional,
        fx=fx,
        source_statements=days,
        checked_at=sample["checkedAt"],
    )
    return list(daily.values()), mtd


def half_up(value):
    return math.floor(value + Fraction(1, 2)) if value >= 0 else -math.floor(-value + Fraction(1, 2))


def oracle(sample):
    missing_snapshot = bool(sample.get("missingSnapshot"))
    provisional = bool(sample.get("provisional", True))
    mtd_observations = {}
    refused = collections.Counter()
    through = None
    mtd_fits_i64 = True

    if missing_snapshot:
        source = None
    else:
        daily = collections.defaultdict(Fraction)
        monthly = collections.defaultdict(Fraction)
        workspaces = collections.defaultdict(set)
        rate = Fraction(7, 8) if sample["currency"] == "EUR" else Fraction(1)
        for raw_row in sample["rows"]:
            day, item, kind, mills, workspace = unpack_row(raw_row)
            model_name = "test-model" if kind == "model" else ""
            cents = Fraction(mills, 10) * rate
            daily[day, item, workspace, kind, model_name] += cents
            monthly[item, kind] += cents
            workspaces[item].add(workspace)
        for _, item, count in sample["refused"]:
            refused[item] += count
            workspaces[item].add(EPICS[item])
        unreferenced_refused = sum(count for _, count in sample.get("unreferencedRefused", []))
        rows_by_date = collections.defaultdict(list)
        for (day, item, workspace, kind, model_name), total in daily.items():
            date_str = f"{sample['month']}-{day:02}"
            amt = half_up(total)
            rows_by_date[date_str].append({
                "date": date_str,
                "boardRepo": BOARD,
                "boardItem": item,
                "workspace": workspace,
                "lineKind": kind,
                "model": model_name or None,
                "currency": sample["currency"],
                "amountCents": amt,
                "isCredit": True if amt < 0 else None,
            })
        row_sort_key = lambda r: (
            r["date"],
            r["boardRepo"],
            r["boardItem"],
            r["workspace"],
            r["lineKind"],
            r["model"] or "",
        )
        kind_totals = {kind: 0 for kind in KINDS}
        for item in sorted({key[0] for key in monthly} | set(refused)):
            kinds = {kind + "Cents": math.ceil(monthly[item, kind]) for kind in KINDS}
            for kind in KINDS:
                kind_totals[kind] += kinds[kind + "Cents"]
            total = sum(kinds.values())
            mtd_observations[str(item)] = {
                "workspaces": sorted(workspaces[item]),
                **kinds,
                "totalCents": total,
                "refusedCalls": refused[item],
                "complete": not refused[item],
            }
            if not all(fits_i64(v) for v in (*kinds.values(), total)):
                mtd_fits_i64 = False
        all_days = (
            [unpack_row(r)[0] for r in sample["rows"]]
            + [day for day, *_ in sample["refused"]]
            + [day for day, _ in sample.get("unreferencedRefused", [])]
        )
        dates = sorted({f"{sample['month']}-{day:02}" for day in all_days})
        through = dates[-1] if dates else None
        total_refused = sum(refused.values()) + unreferenced_refused
        grand_total = sum(e["totalCents"] for e in mtd_observations.values())
        if not all(fits_i64(v) for v in (*kind_totals.values(), grand_total)):
            mtd_fits_i64 = False
        daily_docs = [
            {
                "schema": "workspace-cost-statement/v1",
                "month": sample["month"],
                "date": d,
                "provisional": provisional,
                "rows": sorted(rows_by_date[d], key=row_sort_key),
            }
            for d in dates
        ]
        source = {
            "dailyDocs": daily_docs,
            "dates": dates,
            "asOf": sample.get("asOf") or sample["checkedAt"],
            "checkedAt": sample["checkedAt"],
            "throughDate": through,
            "billThrough": through,
            "month": sample["month"],
            "currency": sample["currency"],
            "provisional": provisional,
            "epics": mtd_observations,
            "totalCents": grand_total,
            "complete": not total_refused,
            "refusedCalls": total_refused,
        }

    if "missing" in sample:
        return source, {"declarationErrors": ["epic-budget-missing"]}

    head_allocs = alloc_caps(sample)
    approval = sample.get("raiseApproval")
    alloc_approval = sample.get("allocRaiseApproval")
    self_errors = []
    if approval is not None and approval["requestedBy"].lower() == approval["approvedBy"].lower():
        self_errors.extend(["budget-raise-self-approval"] * len(SORTED_EPICS))
    if alloc_approval is not None and alloc_approval["requestedBy"].lower() == alloc_approval["approvedBy"].lower():
        self_errors.extend(["budget-raise-self-approval"] * len(head_allocs))
    if self_errors:
        return source, {"declarationErrors": self_errors}

    diff_errors = []
    if "baseCap" in sample and sample["cap"] > sample["baseCap"]:
        if approval is None:
            diff_errors.extend(["budget-raise-approval-missing"] * len(SORTED_EPICS))
        elif approval == sample.get("baseRaiseApproval"):
            diff_errors.extend(["budget-raise-approval-reused"] * len(SORTED_EPICS))
    base_allocs = sample.get("baseAllocations") or {}
    for key in sorted(head_allocs):
        if key in base_allocs and head_allocs[key] > base_allocs[key]:
            if alloc_approval is None:
                diff_errors.append("budget-raise-approval-missing")
            elif alloc_approval == sample.get("baseAllocRaiseApproval"):
                diff_errors.append("budget-raise-approval-reused")
    if diff_errors:
        return source, {"declarationErrors": diff_errors}

    budget_currency = sample.get("budgetsCurrency") or sample["currency"]
    snapshot_rejected = (not missing_snapshot) and (
        sample["receiver"] != INSTALLATION or budget_currency != sample["currency"] or not mtd_fits_i64
    )
    snapshot_present = (not missing_snapshot) and (not snapshot_rejected)

    now_month = utc_month(sample["now"])
    active = snapshot_present and now_month == sample["month"]
    if snapshot_present:
        age = utc_epoch_secs(sample["now"]) - utc_epoch_secs(sample["checkedAt"])
        time_fresh = -300 <= age <= 172800
        fresh_for_month_turn = time_fresh and (
            sample["month"] == now_month or previous_utc_month(now_month) == sample["month"]
        )
        fresh_current_month = time_fresh and sample["month"] == now_month and through is not None
    else:
        fresh_for_month_turn = False
        fresh_current_month = False

    spent = {
        item: max(0, mtd_observations.get(str(item), {}).get("totalCents", 0)) if active else 0
        for item in SORTED_EPICS
    }
    th = sample.get("thresholds") or {"warnPercent": 80, "suspendPercent": 100}
    warn_ratio = Fraction(th["warnPercent"], 100)
    suspend_ratio = Fraction(th["suspendPercent"], 100)
    keys = epic_alloc_keys(sample)
    prior = sample.get("priorSuspended")
    decisions = []
    for item in SORTED_EPICS:
        own = spent[item]
        key = keys[item]
        fractions = [Fraction(own, sample["cap"])]
        remaining = max(0, sample["cap"] - own)
        blocked = active and refused[item] > 0
        cur_alloc = head_allocs.get(key)
        if cur_alloc is not None:
            siblings = [other for other in SORTED_EPICS if keys[other] == key]
            shared_spend = sum(spent[other] for other in siblings)
            fractions.append(Fraction(shared_spend, cur_alloc))
            remaining = min(remaining, max(0, cur_alloc - shared_spend))
            blocked = active and any(refused[other] > 0 for other in siblings)
        ratio = max(fractions)
        eval_state = (
            "suspended"
            if ratio >= suspend_ratio
            else "model-blocked"
            if blocked
            else "warning"
            if ratio >= warn_ratio
            else "ok"
        )
        if prior is not None:
            prior_alloc = prior.get("allocationCapCents")
            alloc_raised = (prior_alloc is not None and cur_alloc is None) or (
                prior_alloc is not None and cur_alloc is not None and cur_alloc > prior_alloc
            )
            can_lift = (
                (bool(prior["month"]) and prior["month"] != now_month and fresh_for_month_turn)
                or (sample["cap"] > prior["epicCapCents"] and fresh_current_month)
                or (alloc_raised and fresh_current_month)
            )
            op_state = eval_state if can_lift else "suspended"
        elif not fresh_for_month_turn and eval_state != "suspended":
            op_state = "stale"
        else:
            op_state = eval_state
        decisions.append({
            "boardRepo": BOARD,
            "boardItem": item,
            "spentCents": own,
            "remainingCents": 0 if blocked else remaining,
            "incompleteSpend": blocked,
            "provisional": provisional if active else True,
            "state": op_state,
        })
    consumer = {"fresh": fresh_for_month_turn, "decisions": decisions}
    if missing_snapshot:
        consumer["snapshotMissing"] = True
    if snapshot_rejected:
        consumer["snapshotRejected"] = True
    return source, consumer


def ledger_observations(daily, mtd):
    if mtd is None:
        return None
    row_sort_key = lambda r: (
        r["date"],
        r["boardRepo"],
        r["boardItem"],
        r["workspace"],
        r["lineKind"],
        r["model"] or "",
    )
    daily_docs = [
        {
            "schema": doc["schema"],
            "month": doc["month"],
            "date": doc["date"],
            "provisional": doc["provisional"],
            "rows": sorted(
                (
                    {
                        "date": row["date"],
                        "boardRepo": row["boardRepo"],
                        "boardItem": row["boardItem"],
                        "workspace": row["workspace"],
                        "lineKind": row["lineKind"],
                        "model": row.get("model"),
                        "currency": row["currency"],
                        "amountCents": row["amountCents"],
                        "isCredit": row.get("isCredit"),
                    }
                    for row in doc["rows"]
                ),
                key=row_sort_key,
            ),
        }
        for doc in daily
    ]
    fields = ["workspaces"] + [kind + "Cents" for kind in KINDS] + ["totalCents", "refusedCalls", "complete"]
    epics = {str(e["boardItem"]): {key: e[key] for key in fields} for e in mtd["epics"]}
    return {
        "dailyDocs": daily_docs,
        "dates": [doc["date"] for doc in daily],
        "epics": epics,
        **{
            key: mtd[key]
            for key in (
                "month",
                "currency",
                "asOf",
                "checkedAt",
                "provisional",
                "throughDate",
                "billThrough",
                "totalCents",
                "complete",
                "refusedCalls",
            )
        },
    }


def declaration_trees(directory, sample, doc):
    for side in ("base", "head"):
        tree = directory / side
        shutil.copytree(TEMPLATE / "streams", tree / "streams")
        shutil.copyfile(TEMPLATE / "tombstones.yaml", tree / "tombstones.yaml")
        installation = (TEMPLATE / "installation.yaml").read_text(encoding="utf-8")
        (tree / "installation.yaml").write_text(
            installation + "  budgets:\n    required: true\n",
            encoding="utf-8",
        )
        value = copy.deepcopy(doc)
        if side == "base":
            if "baseCap" in sample:
                for entry in value["budgets"]["epics"]:
                    entry["monthlyBudgetCents"] = sample["baseCap"]
                    if "baseRaiseApproval" in sample:
                        entry["raiseApproval"] = copy.deepcopy(sample["baseRaiseApproval"])
                    else:
                        entry.pop("raiseApproval", None)
            if "baseAllocations" in sample:
                base_allocs = sample["baseAllocations"]
                if base_allocs:
                    base_entries = []
                    for key in sorted(base_allocs):
                        ae = {"allocationKey": key, "monthlyBudgetCents": base_allocs[key]}
                        if sample.get("baseAllocRaiseApproval") is not None:
                            ae["raiseApproval"] = copy.deepcopy(sample["baseAllocRaiseApproval"])
                        base_entries.append(ae)
                    value["budgets"]["allocations"] = base_entries
                else:
                    value["budgets"].pop("allocations", None)
        (tree / "budgets.yaml").write_text(encode(value) + "\n", encoding="utf-8")


def fail(label, record, expected, observed, exit_code=1):
    print(
        encode({
            "case": record["id"],
            "phase": label,
            "inputs": record["inputs"],
            "expected": expected,
            "observed": observed,
        }),
        file=sys.stderr,
    )
    raise SystemExit(exit_code)


def verify(label, record, expected, observed):
    if encode(expected) != encode(observed):
        fail(label, record, expected, observed, exit_code=1)


def run_publisher_case(sample, publisher, expected_ledger):
    record = {"id": sample["id"], "inputs": sample}
    try:
        daily, mtd = produce(sample, publisher)
        observed = ledger_observations(daily, mtd)
    except Exception as exc:
        fail("publisher", record, expected_ledger, {"error": f"{type(exc).__name__}: {exc}"})
    verify("publisher", record, expected_ledger, observed)
    return daily, mtd


def verify_consumer_observations(records, observations, plant=False):
    if len(observations) != len(records):
        seen_ids = set()
        for line in observations:
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and isinstance(obj.get("id"), str):
                seen_ids.add(obj["id"])
        failing = next(
            (rec for rec in records if rec["id"] not in seen_ids),
            records[0] if records else {"id": "<none>", "inputs": None},
        )
        fail(
            "consumer",
            failing,
            {"count": len(records)},
            {"count": len(observations), "returnedIds": sorted(seen_ids)},
        )
    for record, line in zip(records, observations):
        try:
            observed = json.loads(line)
        except json.JSONDecodeError as exc:
            fail("consumer", record, record["expected"]["consumer"], {"error": f"invalid JSON: {exc}", "raw": line})
        if not isinstance(observed, dict):
            fail("consumer", record, record["expected"]["consumer"], observed)
        obs_id = observed.pop("id", None)
        if obs_id != record["id"]:
            fail(
                "consumer",
                record,
                {"id": record["id"], **record["expected"]["consumer"]},
                {"id": obs_id, **observed},
            )
        verify("consumer", record, record["expected"]["consumer"], observed)
    if plant:
        first = records[0] if records else {"id": "<none>", "inputs": None}
        fail(
            "plant",
            first,
            {"discrepancyDetected": True},
            {"discrepancyDetected": False, "error": "planted one-cent discrepancy was not detected"},
            exit_code=2,
        )


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--iac-repo", type=Path, required=True, help="local Git repository containing pinned producer")
    cli.add_argument("--producer-rev", default=PRODUCER, help=f"Git revision in --iac-repo (default: {PRODUCER})")
    cli.add_argument("--seed", type=int, default=144)
    cli.add_argument("--cases", type=int, default=64, help="generated cases in addition to fixed regressions")
    cli.add_argument("--case", help="run only this case ID")
    cli.add_argument("--export", type=Path, help="write successful corpus to JSON Lines")
    cli.add_argument("--plant", action="store_true", help="perturb a consumer input by one cent")
    args = cli.parse_args(argv)
    if args.cases < 0:
        cli.error("--cases must be nonnegative")
    samples = [s for s in scenarios(args.seed, args.cases) if args.case is None or s["id"] == args.case]
    if not samples:
        cli.error("case not found for this --seed and --cases")
    producer_sha = resolve_producer_rev(args.iac_repo, args.producer_rev)
    with tempfile.TemporaryDirectory(prefix="workspace-budget-") as temp:
        path = Path(temp)
        publisher = read_producer(args.iac_repo, path / "producer", producer_sha)
        records, requests = [], []
        for sample in samples:
            doc = budgets(sample)
            expected_ledger, expected_consumer = oracle(sample)
            daily, mtd = run_publisher_case(sample, publisher, expected_ledger)
            record = {
                "schema": "workspace-budget-corpus/v1",
                "producer": producer_sha,
                "id": sample["id"],
                "inputs": sample,
                "budgets": doc,
                "daily": daily,
                "mtd": mtd,
                "now": sample["now"],
                "expected": {"ledger": expected_ledger, "consumer": expected_consumer},
            }
            actual = copy.deepcopy(mtd)
            if args.plant and not records:
                if actual is None or not actual["epics"]:
                    cli.error("--plant needs a case with a priced epic")
                for obj in (actual, actual["epics"][0]):
                    obj["computeCents"] += 1
                    obj["totalCents"] += 1
            tree = path / sample["id"]
            declaration_trees(tree, sample, doc)
            records.append(record)
            request = {
                "id": sample["id"],
                "base": str(tree / "base"),
                "head": str(tree / "head"),
                "mtd": actual,
                "now": sample["now"],
                "installation": sample["receiver"],
                "board": BOARD,
            }
            if sample.get("priorSuspended") is not None:
                request["priorSuspended"] = sample["priorSuspended"]
            requests.append(request)
        process = subprocess.run(
            [
                "cargo",
                "run",
                "--quiet",
                "--offline",
                "--locked",
                "--manifest-path",
                "controller/Cargo.toml",
                "--package",
                "workspace-controller",
                "--example",
                "budget_differential",
            ],
            cwd=ROOT,
            input="".join(encode(q) + "\n" for q in requests),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if process.returncode != 0:
            first = records[0] if records else {"id": "<none>", "inputs": None}
            fail(
                "consumer",
                first,
                {"returncode": 0},
                {"returncode": process.returncode, "stderr": process.stderr.strip()},
            )
        verify_consumer_observations(records, process.stdout.splitlines(), plant=args.plant)
        if args.export:
            args.export.write_text("".join(encode(record) + "\n" for record in records), encoding="utf-8")
        print(f"PASS {len(records)} budget cases; seed {args.seed}; producer {producer_sha}")


if __name__ == "__main__":
    main()
