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
from datetime import datetime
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


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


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
        "checkedAt": CHECKED,
        "now": CHECKED,
        "currency": "USD",
        "budgetsCurrency": None,
        "provisional": True,
        "cap": 10000,
        "shared": None,
        "thresholds": None,
        "refused": [],
        "unreferencedRefused": [],
        "receiver": INSTALLATION,
    }
    sample.update(overrides)
    return sample


def scenarios(seed, count):
    # Amounts in source rows are signed thousandths of one US dollar, before rounding.
    e1, e2 = FIRST_EPIC, SECOND_EPIC
    for cents in (7999, 8000, 9999, 10000):
        yield case(f"threshold-{cents}", [(30, e1, "compute", cents * 10)])
    custom_th = {"warnPercent": 60, "suspendPercent": 90}
    for cents in (5999, 6000, 8999, 9000):
        yield case(f"custom-threshold-{cents}", [(30, e1, "compute", cents * 10)], thresholds=custom_th)
    yield case("shared-warning", [(30, e1, "compute", 39000), (30, e2, "volumes", 41000)], shared=10000)
    yield case("shared-suspension", [(30, e1, "compute", 51000), (30, e2, "snapshots", 49000)], shared=10000)
    yield case("subcent-daily-zero", [(29, e1, "compute", 4), (30, e1, "compute", 4)])
    yield case("credit-and-ties", [(29, e1, "model", 5), (30, e1, "volumes", -15)])
    yield case("net-credit-clamped", [(30, e1, "volumes", -500)])
    yield case("exchange-and-credits", [(29, e1, "model", 130), (30, e2, "snapshots", -13)], currency="EUR")
    yield case("provisional-final", [(30, e1, "compute", 25000)], provisional=False)
    yield case("refused-one", [(30, e2, "compute", 1000)], refused=[(30, e1, 2)])
    yield case("refused-shared", [(30, e2, "snapshots", 12000)], shared=11000, refused=[(30, e1, 1)])
    yield case("refused-suspended", [(30, e1, "compute", 103000)], refused=[(30, e1, 1)])
    yield case("refused-unreferenced", [(30, e1, "compute", 1000)], unreferencedRefused=[(30, 2)])
    yield case("month-turn", [(30, e1, "model", 110000)], now="2026-12-01T00:00:00Z")
    yield case(
        "month-turn-after-refusal",
        [(30, e1, "compute", 1000)],
        shared=12000,
        refused=[(30, e2, 1)],
        now="2026-12-01T00:00:00Z",
    )
    yield case(
        "year-turn",
        [(31, e1, "compute", 120000)],
        month="2026-12",
        checkedAt="2026-12-31T23:59:59Z",
        now="2027-01-01T00:00:00Z",
    )
    yield case("empty-new-month", month="2026-12", checkedAt="2026-12-01T00:00:00Z", now="2026-12-01T00:00:01Z")
    yield case("fresh-exact-48h", [(28, e1, "volumes", 40000)], checkedAt="2026-11-28T23:59:59Z")
    yield case("stale-snapshot", [(28, e1, "volumes", 40000)], checkedAt="2026-11-28T23:59:58Z")
    yield case("fresh-exact-skew", [(27, e1, "compute", 10000)], now="2026-11-30T23:54:59Z")
    yield case("future-skew", [(27, e1, "compute", 10000)], now="2026-11-30T23:54:58Z")
    yield case("other-installation", [(30, e1, "compute", 1000)], receiver="other-local")
    yield case("currency-mismatch", [(30, e1, "compute", 1000)], currency="EUR", budgetsCurrency="USD")
    yield case("missing-required-epic", missing=e2)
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
        "raise-approved",
        [(30, e1, "compute", 50000)],
        baseCap=9999,
        raiseApproval={
            "requestedBy": "acct-alpha",
            "approvedBy": "acct-beta",
            "approvedAt": "2026-11-30",
            "reason": "expand monthly allocation",
        },
    )
    rng = random.Random(seed)
    for index in range(count):
        rows = [
            (rng.randrange(1, 31), rng.choice(SORTED_EPICS), rng.choice(KINDS), rng.randrange(-59, 85003))
            for _ in range(rng.randrange(1, 15))
        ]
        yield case(
            f"generated-{seed}-{index}",
            rows,
            cap=rng.randrange(1, 30000),
            shared=rng.choice([None, rng.randrange(1, 40000)]),
            currency=rng.choice(["EUR", "USD"]),
            provisional=rng.choice([True, False]),
            refused=[(rng.randrange(1, 31), rng.choice(SORTED_EPICS), 1)] if index % 5 == 0 else [],
            unreferencedRefused=[(rng.randrange(1, 31), 1)] if index % 11 == 0 else [],
        )


def budgets(sample):
    entries = []
    for item in SORTED_EPICS:
        if item != sample.get("missing"):
            entry = {
                "boardRepo": BOARD,
                "boardItem": item,
                "allocationKey": "alloc-shared",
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
    if sample["shared"] is not None:
        spec["allocations"] = [{"allocationKey": "alloc-shared", "monthlyBudgetCents": sample["shared"]}]
    return {"schema": "workspaces/v1", "budgets": spec}


def produce(sample, publisher):
    days = collections.defaultdict(lambda: {"linien": [], "refused": []})
    for day, item, kind, mills in sample["rows"]:
        date = f"{sample['month']}-{day:02}"
        amount = f"{'-' if mills < 0 else ''}{abs(mills) // 1000}.{abs(mills) % 1000:03}"
        row = {
            "linie": "board-item",
            "board_repo": BOARD,
            "board_item": item,
            "stream": EPICS[item],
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
    mtd = publisher.mtd_epic_spend(
        daily,
        month,
        currency,
        sample["checkedAt"],
        provisional,
        fx=fx,
        source_statements=days,
        checked_at=sample["checkedAt"],
    )
    return list(daily.values()), mtd


def half_up(value):
    return math.floor(value + Fraction(1, 2)) if value >= 0 else -math.floor(-value + Fraction(1, 2))


def oracle(sample):
    daily = collections.defaultdict(Fraction)
    monthly = collections.defaultdict(Fraction)
    refused = collections.Counter()
    rate = Fraction(7, 8) if sample["currency"] == "EUR" else Fraction(1)
    for day, item, kind, mills in sample["rows"]:
        cents = Fraction(mills, 10) * rate
        daily[day, item, kind] += cents
        monthly[item, kind] += cents
    for _, item, count in sample["refused"]:
        refused[item] += count
    unreferenced_refused = sum(count for _, count in sample.get("unreferencedRefused", []))
    day_observations = sorted([day, item, kind, half_up(total)] for (day, item, kind), total in daily.items())
    mtd_observations = {}
    for item in sorted({key[0] for key in monthly} | set(refused)):
        kinds = {kind + "Cents": math.ceil(monthly[item, kind]) for kind in KINDS}
        mtd_observations[str(item)] = {
            **kinds,
            "totalCents": sum(kinds.values()),
            "refusedCalls": refused[item],
            "complete": not refused[item],
        }
    all_days = (
        [day for day, *_ in sample["rows"]]
        + [day for day, *_ in sample["refused"]]
        + [day for day, _ in sample.get("unreferencedRefused", [])]
    )
    dates = sorted({f"{sample['month']}-{day:02}" for day in all_days})
    through = dates[-1] if dates else None
    total_refused = sum(refused.values()) + unreferenced_refused
    provisional = bool(sample.get("provisional", True))
    source = {
        "daily": day_observations,
        "dates": dates,
        "throughDate": through,
        "billThrough": through,
        "month": sample["month"],
        "currency": sample["currency"],
        "provisional": provisional,
        "epics": mtd_observations,
        "totalCents": sum(e["totalCents"] for e in mtd_observations.values()),
        "complete": not total_refused,
        "refusedCalls": total_refused,
    }
    if "missing" in sample:
        return source, {"declarationErrors": ["epic-budget-missing"]}
    if "baseCap" in sample:
        approval = sample.get("raiseApproval")
        if approval is None:
            return source, {"declarationErrors": ["budget-raise-approval-missing"] * len(SORTED_EPICS)}
        if approval["requestedBy"].lower() == approval["approvedBy"].lower():
            return source, {"declarationErrors": ["budget-raise-self-approval"] * len(SORTED_EPICS)}
    budget_currency = sample.get("budgetsCurrency") or sample["currency"]
    if sample["receiver"] != INSTALLATION or budget_currency != sample["currency"]:
        return source, {"snapshotRejected": True}
    active = sample["now"][:7] == sample["month"]
    spent = {
        item: max(0, mtd_observations.get(str(item), {}).get("totalCents", 0)) if active else 0
        for item in SORTED_EPICS
    }
    th = sample.get("thresholds") or {"warnPercent": 80, "suspendPercent": 100}
    warn_ratio = Fraction(th["warnPercent"], 100)
    suspend_ratio = Fraction(th["suspendPercent"], 100)
    decisions = []
    for item, own in spent.items():
        fractions = [Fraction(own, sample["cap"])]
        remaining = max(0, sample["cap"] - own)
        blocked = active and refused[item] > 0
        if sample["shared"] is not None:
            shared_spend = sum(spent.values())
            fractions.append(Fraction(shared_spend, sample["shared"]))
            remaining = min(remaining, max(0, sample["shared"] - shared_spend))
            blocked = active and any(refused.values())
        ratio = max(fractions)
        state = (
            "suspended"
            if ratio >= suspend_ratio
            else "model-blocked"
            if blocked
            else "warning"
            if ratio >= warn_ratio
            else "ok"
        )
        decisions.append({
            "boardRepo": BOARD,
            "boardItem": item,
            "spentCents": own,
            "remainingCents": 0 if blocked else remaining,
            "incompleteSpend": blocked,
            "provisional": provisional if active else True,
            "state": state,
        })
    age = (
        datetime.fromisoformat(sample["now"].replace("Z", "+00:00"))
        - datetime.fromisoformat(sample["checkedAt"].replace("Z", "+00:00"))
    ).total_seconds()
    return source, {"fresh": -300 <= age <= 172800, "decisions": decisions}


def ledger_observations(daily, mtd):
    rows = sorted(
        [int(doc["date"][-2:]), row["boardItem"], row["lineKind"], row["amountCents"]]
        for doc in daily
        for row in doc["rows"]
    )
    fields = [kind + "Cents" for kind in KINDS] + ["totalCents", "refusedCalls", "complete"]
    epics = {str(e["boardItem"]): {key: e[key] for key in fields} for e in mtd["epics"]}
    return {
        "daily": rows,
        "dates": [doc["date"] for doc in daily],
        "epics": epics,
        **{
            key: mtd[key]
            for key in (
                "month",
                "currency",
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
        if side == "base" and "baseCap" in sample:
            for entry in value["budgets"]["epics"]:
                entry["monthlyBudgetCents"] = sample["baseCap"]
                entry.pop("raiseApproval", None)
        (tree / "budgets.yaml").write_text(encode(value) + "\n", encoding="utf-8")


def verify(label, record, expected, observed):
    if expected != observed:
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
        raise SystemExit(1)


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
            daily, mtd = produce(sample, publisher)
            expected_ledger, expected_consumer = oracle(sample)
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
            verify("publisher", record, expected_ledger, ledger_observations(daily, mtd))
            actual = copy.deepcopy(mtd)
            if args.plant and not records:
                if not actual["epics"]:
                    cli.error("--plant needs a case with a priced epic")
                for obj in (actual, actual["epics"][0]):
                    obj["computeCents"] += 1
                    obj["totalCents"] += 1
            tree = path / sample["id"]
            declaration_trees(tree, sample, doc)
            records.append(record)
            requests.append({
                "base": str(tree / "base"),
                "head": str(tree / "head"),
                "mtd": actual,
                "now": sample["now"],
                "installation": sample["receiver"],
                "board": BOARD,
            })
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
            text=True,
            check=True,
        )
        observations = process.stdout.splitlines()
        if len(observations) != len(records):
            raise ValueError(f"consumer returned {len(observations)} observations for {len(records)} requests")
        for record, line in zip(records, observations):
            verify("consumer", record, record["expected"]["consumer"], json.loads(line))
        if args.plant:
            raise RuntimeError("planted one-cent discrepancy was not detected")
        if args.export:
            args.export.write_text("".join(encode(record) + "\n" for record in records), encoding="utf-8")
        print(f"PASS {len(records)} budget cases; seed {args.seed}; producer {producer_sha}")


if __name__ == "__main__":
    main()
