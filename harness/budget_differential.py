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
IDENTITY = yaml.safe_load((TEMPLATE / "installation.yaml").read_text())["installation"]
BOARD = urlsplit(IDENTITY["git"]["declarationRepo"]).path.strip("/").removesuffix(".git")
INSTALLATION = IDENTITY["name"]
EPICS = {}
for stream_file in sorted((TEMPLATE / "streams").glob("*.yaml")):
    stream = yaml.safe_load(stream_file.read_text())["stream"]
    EPICS[stream["boardItem"]] = stream["name"]
KINDS = ("compute", "volumes", "snapshots", "model")
NOVEMBER = "2026-11"
CHECKED = "2026-11-30T23:59:59Z"


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def read_producer(repo, dest):
    dest.mkdir()
    for name in ("publish.py", "cloud_run.py", "bezug.py"):
        contents = subprocess.check_output(["git", "-C", repo, "show", f"{PRODUCER}:ledger/{name}"])
        (dest / name).write_bytes(contents)
    sys.path.insert(0, str(dest))
    publisher = importlib.import_module("publish")
    publisher.ledger.configure({
        "installation": INSTALLATION, "factory": IDENTITY["factory"], "account": "0" * 12,
        "region": "eu-central-1", "natTyp": "t4g.nano", "deklaration": "local-fixture", "zeitplan": "daily",
    })
    return publisher


def case(case_id, rows=(), **overrides):
    sample = {
        "id": case_id, "rows": list(rows), "month": NOVEMBER, "checkedAt": CHECKED, "now": CHECKED,
        "currency": "USD", "cap": 10000, "shared": None, "refused": [], "receiver": INSTALLATION,
    }
    sample.update(overrides)
    return sample


def scenarios(seed, count):
    # Amounts in source rows are signed thousandths of one US dollar, before rounding.
    for cents in (7999, 8000, 9999, 10000):
        yield case(f"threshold-{cents}", [(30, 22, "compute", cents * 10)])
    yield case("shared-warning", [(30, 22, "compute", 39000), (30, 23, "volumes", 41000)], shared=10000)
    yield case("shared-suspension", [(30, 22, "compute", 51000), (30, 23, "snapshots", 49000)], shared=10000)
    yield case("subcent-daily-zero", [(29, 22, "compute", 4), (30, 22, "compute", 4)])
    yield case("credit-and-ties", [(29, 22, "model", 5), (30, 22, "volumes", -15)])
    yield case("exchange-and-credits", [(29, 22, "model", 130), (30, 23, "snapshots", -13)], currency="EUR")
    yield case("refused-one", [(30, 23, "compute", 1000)], refused=[(30, 22, 2)])
    yield case("refused-shared", [(30, 23, "snapshots", 12000)], shared=11000, refused=[(30, 22, 1)])
    yield case("refused-suspended", [(30, 22, "compute", 103000)], refused=[(30, 22, 1)])
    yield case("month-turn", [(30, 22, "model", 110000)], now="2026-12-01T00:00:00Z")
    yield case("month-turn-after-refusal", [(30, 22, "compute", 1000)], shared=12000,
               refused=[(30, 23, 1)], now="2026-12-01T00:00:00Z")
    yield case("empty-new-month", month="2026-12", checkedAt="2026-12-01T00:00:00Z", now="2026-12-01T00:00:01Z")
    yield case("stale-snapshot", [(27, 22, "volumes", 40000)], checkedAt="2026-11-27T23:59:59Z")
    yield case("future-skew", [(27, 22, "compute", 10000)], now="2026-11-30T23:54:58Z")
    yield case("other-installation", [(30, 22, "compute", 1000)], receiver="other-local")
    yield case("missing-required-epic", missing=23)
    yield case("raise-without-approval", baseCap=9999)
    rng = random.Random(seed)
    for index in range(count):
        rows = [(rng.randrange(1, 31), rng.choice(list(EPICS)), rng.choice(KINDS), rng.randrange(-59, 85003))
                for _ in range(rng.randrange(1, 15))]
        yield case(f"generated-{seed}-{index}", rows, cap=rng.randrange(1, 30000),
                   shared=rng.choice([None, rng.randrange(1, 40000)]), currency=rng.choice(["EUR", "USD"]),
                   refused=[(rng.randrange(1, 31), rng.choice(list(EPICS)), 1)] if index % 5 == 0 else [])


def budgets(sample):
    entries = []
    for item in EPICS:
        if item != sample.get("missing"):
            entries.append({"boardRepo": BOARD, "boardItem": item, "allocationKey": "alloc-shared",
                            "monthlyBudgetCents": sample["cap"]})
    spec = {"singleWriter": "declarations", "monthReset": "utc-calendar-month", "carryOver": False,
            "currency": sample["currency"], "epics": entries}
    if sample["shared"] is not None:
        spec["allocations"] = [{"allocationKey": "alloc-shared", "monthlyBudgetCents": sample["shared"]}]
    return {"schema": "workspaces/v1", "budgets": spec}


def produce(sample, publisher):
    days = collections.defaultdict(lambda: {"linien": [], "refused": []})
    for day, item, kind, mills in sample["rows"]:
        date = f"{sample['month']}-{day:02}"
        amount = f"{'-' if mills < 0 else ''}{abs(mills) // 1000}.{abs(mills) % 1000:03}"
        row = {"linie": "board-item", "board_repo": BOARD, "board_item": item, "stream": EPICS[item],
               "kosten_art": kind, "betrag": amount, "waehrung": "USD"}
        if kind == "model":
            row.update(model="test-model", input_tokens=3, cached_input_tokens=1, output_tokens=2)
        days[date]["linien"].append(row)
    for day, item, count in sample["refused"]:
        date = f"{sample['month']}-{day:02}"
        days[date]["refused"].append({"linie": "board-item", "board_repo": BOARD, "board_item": item,
                                    "stream": EPICS[item], "model": "unpriced", "calls": count,
                                    "input_tokens": 3, "cached_input_tokens": 1, "output_tokens": 2})
    month, currency = sample["month"], sample["currency"]
    fx = {"von": "USD", "nach": "EUR", "kurs": 0.875, "datum": "2026-01-01", "quelle": "fixture rate"} if currency == "EUR" else None
    snapshot = {"billing_month": month, "manifest_sha256": "a" * 64}
    daily = publisher.workspace_cost_statements(days, snapshot, True, currency, fx)
    mtd = publisher.mtd_epic_spend(daily, month, currency, sample["checkedAt"], True, fx=fx,
                                   source_statements=days, checked_at=sample["checkedAt"])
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
    day_observations = sorted([day, item, kind, half_up(total)] for (day, item, kind), total in daily.items())
    mtd_observations = {}
    for item in sorted({key[0] for key in monthly} | set(refused)):
        kinds = {kind + "Cents": math.ceil(monthly[item, kind]) for kind in KINDS}
        mtd_observations[str(item)] = {**kinds, "totalCents": sum(kinds.values()),
                                       "refusedCalls": refused[item], "complete": not refused[item]}
    dates = sorted({f"{sample['month']}-{day:02}" for day, *_ in sample["rows"] + sample["refused"]})
    through = dates[-1] if dates else None
    source = {"daily": day_observations, "dates": dates, "throughDate": through, "billThrough": through,
              "month": sample["month"], "currency": sample["currency"], "epics": mtd_observations,
              "totalCents": sum(e["totalCents"] for e in mtd_observations.values()),
              "complete": not sum(refused.values()), "refusedCalls": sum(refused.values())}
    if "missing" in sample:
        return source, {"declarationErrors": ["epic-budget-missing"]}
    if "baseCap" in sample:
        return source, {"declarationErrors": ["budget-raise-approval-missing"] * len(EPICS)}
    if sample["receiver"] != INSTALLATION:
        return source, {"snapshotRejected": True}
    active = sample["now"][:7] == sample["month"]
    spent = {item: max(0, mtd_observations.get(str(item), {}).get("totalCents", 0)) if active else 0
             for item in EPICS}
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
        state = ("suspended" if ratio >= 1 else "model-blocked" if blocked else
                 "warning" if ratio >= Fraction(4, 5) else "ok")
        decisions.append({"boardRepo": BOARD, "boardItem": item, "spentCents": own,
                          "remainingCents": 0 if blocked else remaining, "incompleteSpend": blocked, "state": state})
    age = (datetime.fromisoformat(sample["now"].replace("Z", "+00:00")) -
           datetime.fromisoformat(sample["checkedAt"].replace("Z", "+00:00"))).total_seconds()
    return source, {"fresh": -300 <= age <= 172800, "decisions": decisions}


def ledger_observations(daily, mtd):
    rows = sorted([int(doc["date"][-2:]), row["boardItem"], row["lineKind"], row["amountCents"]]
                  for doc in daily for row in doc["rows"])
    fields = [kind + "Cents" for kind in KINDS] + ["totalCents", "refusedCalls", "complete"]
    epics = {str(e["boardItem"]): {key: e[key] for key in fields} for e in mtd["epics"]}
    return {"daily": rows, "dates": [doc["date"] for doc in daily], "epics": epics,
            **{key: mtd[key] for key in ("month", "currency", "throughDate", "billThrough", "totalCents", "complete", "refusedCalls")}}


def declaration_trees(directory, sample, doc):
    for side in ("base", "head"):
        tree = directory / side
        shutil.copytree(TEMPLATE / "streams", tree / "streams")
        shutil.copyfile(TEMPLATE / "tombstones.yaml", tree / "tombstones.yaml")
        installation = (TEMPLATE / "installation.yaml").read_text()
        (tree / "installation.yaml").write_text(installation + "  budgets:\n    required: true\n")
        value = copy.deepcopy(doc)
        if side == "base" and "baseCap" in sample:
            for entry in value["budgets"]["epics"]:
                entry["monthlyBudgetCents"] = sample["baseCap"]
        (tree / "budgets.yaml").write_text(encode(value) + "\n")


def verify(label, record, expected, observed):
    if expected != observed:
        print(encode({"case": record["id"], "phase": label, "inputs": record["inputs"],
                      "expected": expected, "observed": observed}), file=sys.stderr)
        raise SystemExit(1)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--iac-repo", type=Path, required=True, help="local Git repository containing pinned producer")
    cli.add_argument("--seed", type=int, default=144)
    cli.add_argument("--cases", type=int, default=64, help="generated cases in addition to fixed regressions")
    cli.add_argument("--case", help="run only this case ID")
    cli.add_argument("--export", type=Path, help="write successful corpus to JSON Lines")
    cli.add_argument("--plant", action="store_true", help="perturb a consumer input by one cent")
    args = cli.parse_args()
    if args.cases < 0:
        cli.error("--cases must be nonnegative")
    samples = [s for s in scenarios(args.seed, args.cases) if args.case is None or s["id"] == args.case]
    if not samples:
        cli.error("case not found for this --seed and --cases")
    with tempfile.TemporaryDirectory(prefix="workspace-budget-") as temp:
        path = Path(temp)
        publisher = read_producer(args.iac_repo, path / "producer")
        records, requests = [], []
        for sample in samples:
            doc = budgets(sample)
            daily, mtd = produce(sample, publisher)
            expected_ledger, expected_consumer = oracle(sample)
            record = {"schema": "workspace-budget-corpus/v1", "producer": PRODUCER, "id": sample["id"],
                      "inputs": sample, "budgets": doc, "daily": daily, "mtd": mtd, "now": sample["now"],
                      "expected": {"ledger": expected_ledger, "consumer": expected_consumer}}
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
            requests.append({"base": str(tree / "base"), "head": str(tree / "head"), "mtd": actual,
                             "now": sample["now"], "installation": sample["receiver"], "board": BOARD})
        process = subprocess.run(["cargo", "run", "--quiet", "--offline", "--locked", "--manifest-path",
                                  "controller/Cargo.toml", "--package", "workspace-controller", "--example",
                                  "budget_differential"], cwd=ROOT, input="".join(encode(q) + "\n" for q in requests),
                                 stdout=subprocess.PIPE, text=True, check=True)
        observations = process.stdout.splitlines()
        if len(observations) != len(records):
            raise ValueError(f"consumer returned {len(observations)} observations for {len(records)} requests")
        for record, line in zip(records, observations):
            verify("consumer", record, record["expected"]["consumer"], json.loads(line))
        if args.plant:
            raise RuntimeError("planted one-cent discrepancy was not detected")
        if args.export:
            args.export.write_text("".join(encode(record) + "\n" for record in records))
        print(f"PASS {len(records)} budget cases; seed {args.seed}; producer {PRODUCER}")


if __name__ == "__main__":
    main()
