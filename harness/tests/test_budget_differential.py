# Feature: WS-COST-6
"""Offline unit tests for harness/budget_differential.py."""

from __future__ import annotations

import contextlib
from fractions import Fraction
import io
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "harness") not in sys.path:
    sys.path.insert(0, str(ROOT / "harness"))

import budget_differential as bd  # noqa: E402


class BudgetDifferentialUnitTests(unittest.TestCase):
    def test_half_up_ties_symmetric_away_from_zero(self) -> None:
        self.assertEqual(bd.half_up(Fraction(4, 10)), 0)
        self.assertEqual(bd.half_up(Fraction(5, 10)), 1)
        self.assertEqual(bd.half_up(Fraction(-4, 10)), 0)
        self.assertEqual(bd.half_up(Fraction(-5, 10)), -1)
        self.assertEqual(bd.half_up(Fraction(-15, 10)), -2)

    def test_scenarios_deterministic_and_cover_required_boundaries(self) -> None:
        first = list(bd.scenarios(144, 16))
        second = list(bd.scenarios(144, 16))
        self.assertEqual(first, second)
        ids = {s["id"] for s in first}
        for required in (
            "threshold-7999",
            "threshold-8000",
            "threshold-9999",
            "threshold-10000",
            "custom-threshold-5999",
            "custom-threshold-6000",
            "custom-threshold-8999",
            "custom-threshold-9000",
            "shared-warning",
            "shared-suspension",
            "distinct-alloc-spend-isolated",
            "distinct-alloc-refusal-isolated",
            "subcent-daily-zero",
            "multi-workspace-subcent",
            "credit-and-ties",
            "net-credit-clamped",
            "exchange-and-credits",
            "provisional-final",
            "refused-one",
            "refused-shared",
            "refused-suspended",
            "refused-unreferenced",
            "month-turn",
            "month-turn-after-refusal",
            "month-turn-prior-suspended-lifts",
            "offset-same-utc-month",
            "offset-next-utc-month",
            "year-turn",
            "empty-new-month",
            "old-asof-fresh-checkedat",
            "fresh-exact-48h",
            "stale-snapshot",
            "stale-snapshot-prior-suspended",
            "stale-two-months",
            "stale-two-months-prior-suspended",
            "fresh-exact-skew",
            "future-skew",
            "missing-snapshot",
            "missing-snapshot-prior-suspended",
            "other-installation",
            "other-installation-prior-suspended",
            "currency-mismatch",
            "max-safe-budget-cap",
            "mtd-i64-max-valid",
            "mtd-i64-overflow-rejected",
            "missing-required-epic",
            "raise-lowered-allowed",
            "raise-unchanged-allowed",
            "raise-without-approval",
            "raise-self-approval",
            "raise-approval-reused",
            "raise-approved",
            "shared-raise-without-approval",
        ):
            self.assertIn(required, ids)

    def test_completed_days_precede_asof_date(self) -> None:
        for sample in bd.scenarios(144, 32):
            if sample.get("missingSnapshot"):
                continue
            as_of_date = bd.parse_utc(sample.get("asOf") or sample["checkedAt"]).strftime("%Y-%m-%d")
            for raw_row in sample["rows"]:
                day = bd.unpack_row(raw_row)[0]
                self.assertLess(f"{sample['month']}-{day:02}", as_of_date, sample["id"])

    def test_oracle_exact_boundaries(self) -> None:
        by_id = {s["id"]: s for s in bd.scenarios(144, 0)}

        # Sub-cent daily values round to 0 daily, but monthly ROUND_CEILING yields 1 cent.
        src, cons = bd.oracle(by_id["subcent-daily-zero"])
        self.assertEqual([r["amountCents"] for d in src["dailyDocs"] for r in d["rows"]], [0, 0])
        self.assertEqual(src["dailyDocs"][0]["schema"], "workspace-cost-statement/v1")
        self.assertEqual(src["dailyDocs"][0]["date"], "2026-11-28")
        self.assertEqual(src["dailyDocs"][1]["date"], "2026-11-29")
        self.assertEqual(src["totalCents"], 1)
        self.assertEqual(cons["decisions"][0]["spentCents"], 1)

        # Multi-workspace sub-cent daily rows on one epic combine via monthly ROUND_CEILING.
        src, cons = bd.oracle(by_id["multi-workspace-subcent"])
        self.assertEqual(len(src["dailyDocs"]), 1)
        self.assertEqual(len(src["dailyDocs"][0]["rows"]), 2)
        self.assertEqual(
            [r["workspace"] for r in src["dailyDocs"][0]["rows"]],
            [f"{bd.EPICS[bd.FIRST_EPIC]}-a", f"{bd.EPICS[bd.FIRST_EPIC]}-b"],
        )
        self.assertEqual([r["amountCents"] for r in src["dailyDocs"][0]["rows"]], [0, 0])
        self.assertEqual(
            src["epics"][str(bd.FIRST_EPIC)]["workspaces"],
            [f"{bd.EPICS[bd.FIRST_EPIC]}-a", f"{bd.EPICS[bd.FIRST_EPIC]}-b"],
        )
        self.assertEqual(src["totalCents"], 1)
        self.assertEqual(cons["decisions"][0]["spentCents"], 1)

        # Distinct allocation keys isolate both spend and refused model calls.
        _, cons = bd.oracle(by_id["distinct-alloc-spend-isolated"])
        self.assertEqual(cons["decisions"][0]["state"], "ok")
        self.assertEqual(cons["decisions"][0]["remainingCents"], 3000)
        self.assertEqual(cons["decisions"][1]["state"], "warning")
        self.assertEqual(cons["decisions"][1]["remainingCents"], 1000)

        _, cons = bd.oracle(by_id["distinct-alloc-refusal-isolated"])
        self.assertEqual(cons["decisions"][0]["state"], "ok")
        self.assertFalse(cons["decisions"][0]["incompleteSpend"])
        self.assertEqual(cons["decisions"][0]["remainingCents"], 8000)
        self.assertEqual(cons["decisions"][1]["state"], "model-blocked")
        self.assertTrue(cons["decisions"][1]["incompleteSpend"])

        # RFC 3339 offsets crossing a UTC month turn normalize strictly to UTC.
        _, same_utc = bd.oracle(by_id["offset-same-utc-month"])
        self.assertTrue(same_utc["fresh"])
        self.assertEqual(same_utc["decisions"][0]["spentCents"], 10000)
        self.assertEqual(same_utc["decisions"][0]["state"], "suspended")

        _, next_utc = bd.oracle(by_id["offset-next-utc-month"])
        self.assertTrue(next_utc["fresh"])
        self.assertEqual(next_utc["decisions"][0]["spentCents"], 0)
        self.assertEqual(next_utc["decisions"][0]["state"], "ok")

        # Negative net credit marks isCredit on daily row and clamps consumer spend to 0.
        src, cons = bd.oracle(by_id["net-credit-clamped"])
        self.assertTrue(src["dailyDocs"][0]["rows"][0]["isCredit"])
        self.assertEqual(src["totalCents"], -50)
        self.assertEqual(cons["decisions"][0]["spentCents"], 0)
        self.assertEqual(cons["decisions"][0]["remainingCents"], 10000)
        self.assertEqual(cons["decisions"][0]["state"], "ok")

        # Unreferenced refused calls mark top-level incomplete without blocking epics.
        src, cons = bd.oracle(by_id["refused-unreferenced"])
        self.assertFalse(src["complete"])
        self.assertEqual(src["refusedCalls"], 2)
        self.assertTrue(src["epics"][str(bd.FIRST_EPIC)]["complete"])
        self.assertEqual(cons["decisions"][0]["state"], "ok")
        self.assertFalse(cons["decisions"][0]["incompleteSpend"])

        # Freshness, >1-month staleness, missing, and rejected operational states.
        old_asof_src, old_asof_cons = bd.oracle(by_id["old-asof-fresh-checkedat"])
        self.assertEqual(old_asof_src["asOf"], "2026-11-20T00:00:00Z")
        self.assertEqual(old_asof_src["checkedAt"], bd.CHECKED)
        self.assertTrue(old_asof_cons["fresh"])
        self.assertTrue(bd.oracle(by_id["fresh-exact-48h"])[1]["fresh"])
        _, stale = bd.oracle(by_id["stale-snapshot"])
        self.assertFalse(stale["fresh"])
        self.assertEqual(stale["decisions"][0]["state"], "stale")
        _, stale_susp = bd.oracle(by_id["stale-snapshot-prior-suspended"])
        self.assertFalse(stale_susp["fresh"])
        self.assertEqual(stale_susp["decisions"][0]["state"], "suspended")
        _, two_mo = bd.oracle(by_id["stale-two-months"])
        self.assertFalse(two_mo["fresh"])
        self.assertEqual(two_mo["decisions"][0]["state"], "stale")
        _, two_mo_susp = bd.oracle(by_id["stale-two-months-prior-suspended"])
        self.assertFalse(two_mo_susp["fresh"])
        self.assertEqual(two_mo_susp["decisions"][0]["state"], "suspended")
        self.assertTrue(bd.oracle(by_id["fresh-exact-skew"])[1]["fresh"])
        _, future = bd.oracle(by_id["future-skew"])
        self.assertFalse(future["fresh"])
        self.assertEqual(future["decisions"][0]["state"], "stale")
        _, missing = bd.oracle(by_id["missing-snapshot"])
        self.assertTrue(missing["snapshotMissing"])
        self.assertEqual(missing["decisions"][0]["state"], "stale")
        _, missing_susp = bd.oracle(by_id["missing-snapshot-prior-suspended"])
        self.assertTrue(missing_susp["snapshotMissing"])
        self.assertEqual(missing_susp["decisions"][0]["state"], "suspended")
        _, other = bd.oracle(by_id["other-installation"])
        self.assertTrue(other["snapshotRejected"])
        self.assertEqual(other["decisions"][0]["state"], "stale")
        _, other_susp = bd.oracle(by_id["other-installation-prior-suspended"])
        self.assertTrue(other_susp["snapshotRejected"])
        self.assertEqual(other_susp["decisions"][0]["state"], "suspended")
        _, cur_mm = bd.oracle(by_id["currency-mismatch"])
        self.assertTrue(cur_mm["snapshotRejected"])
        self.assertEqual(cur_mm["decisions"][0]["state"], "stale")
        _, lifted = bd.oracle(by_id["month-turn-prior-suspended-lifts"])
        self.assertTrue(lifted["fresh"])
        self.assertEqual(lifted["decisions"][0]["state"], "ok")

        # Integer limits: 2^53 - 1 cap, i64::MAX valid, i64::MAX + 1 rejected.
        _, safe_cap = bd.oracle(by_id["max-safe-budget-cap"])
        self.assertEqual(safe_cap["decisions"][0]["remainingCents"], bd.MAX_SAFE_BUDGET_CENTS - 100)
        _, i64_ok = bd.oracle(by_id["mtd-i64-max-valid"])
        self.assertEqual(i64_ok["decisions"][0]["spentCents"], bd.I64_MAX)
        self.assertEqual(i64_ok["decisions"][0]["state"], "suspended")
        _, i64_over = bd.oracle(by_id["mtd-i64-overflow-rejected"])
        self.assertTrue(i64_over["snapshotRejected"])
        self.assertEqual(i64_over["decisions"][0]["state"], "stale")

        # Year turn resets spend and marks provisional true.
        _, cons = bd.oracle(by_id["year-turn"])
        self.assertEqual(cons["decisions"][0]["spentCents"], 0)
        self.assertEqual(cons["decisions"][0]["state"], "ok")
        self.assertTrue(cons["decisions"][0]["provisional"])

        # Four-eyes raise approval states (lowered/unchanged allowed, reused & shared raises refused).
        self.assertEqual(bd.oracle(by_id["raise-lowered-allowed"])[1]["decisions"][0]["state"], "ok")
        self.assertEqual(bd.oracle(by_id["raise-unchanged-allowed"])[1]["decisions"][0]["state"], "ok")
        self.assertEqual(
            bd.oracle(by_id["raise-without-approval"])[1],
            {"declarationErrors": ["budget-raise-approval-missing"] * len(bd.SORTED_EPICS)},
        )
        self.assertEqual(
            bd.oracle(by_id["raise-self-approval"])[1],
            {"declarationErrors": ["budget-raise-self-approval"] * len(bd.SORTED_EPICS)},
        )
        self.assertEqual(
            bd.oracle(by_id["raise-approval-reused"])[1],
            {"declarationErrors": ["budget-raise-approval-reused"] * len(bd.SORTED_EPICS)},
        )
        self.assertEqual(
            bd.oracle(by_id["shared-raise-without-approval"])[1],
            {"declarationErrors": ["budget-raise-approval-missing"]},
        )
        _, cons = bd.oracle(by_id["raise-approved"])
        self.assertTrue(cons["fresh"])
        self.assertEqual(cons["decisions"][0]["state"], "ok")

    def test_verify_reports_case_id_and_inputs_on_discrepancy(self) -> None:
        sample = bd.case("threshold-7999", [(29, bd.FIRST_EPIC, "compute", 79990)])
        record = {"id": sample["id"], "inputs": sample}
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            with self.assertRaises(SystemExit) as ctx:
                bd.verify("consumer", record, {"state": "ok"}, {"state": "warning"})
        self.assertEqual(ctx.exception.code, 1)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["case"], "threshold-7999")
        self.assertEqual(payload["phase"], "consumer")
        self.assertEqual(payload["inputs"], json.loads(bd.encode(sample)))
        self.assertEqual(payload["expected"], {"state": "ok"})
        self.assertEqual(payload["observed"], {"state": "warning"})

    def test_publisher_exception_reports_structured_case_id_and_inputs(self) -> None:
        sample = bd.case("broken-publisher", [(29, bd.FIRST_EPIC, "compute", 1000)])

        class BrokenPublisher:
            def workspace_cost_statements(self, *_args, **_kwargs):
                raise ValueError("synthetic publisher failure")

        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            with self.assertRaises(SystemExit) as ctx:
                bd.run_publisher_case(sample, BrokenPublisher(), {"month": bd.NOVEMBER})
        self.assertEqual(ctx.exception.code, 1)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["case"], "broken-publisher")
        self.assertEqual(payload["phase"], "publisher")
        self.assertEqual(payload["inputs"], json.loads(bd.encode(sample)))
        self.assertIn("synthetic publisher failure", payload["observed"]["error"])

    def test_consumer_error_object_and_undetected_plant_exit_codes(self) -> None:
        sample = bd.case("threshold-7999", [(29, bd.FIRST_EPIC, "compute", 79990)])
        record = {
            "id": sample["id"],
            "inputs": sample,
            "expected": {"consumer": {"fresh": True, "decisions": []}},
        }

        # Consumer per-case structured error exits 1 with case ID and inputs.
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            with self.assertRaises(SystemExit) as ctx:
                bd.verify_consumer_observations(
                    [record],
                    [bd.encode({"id": "threshold-7999", "error": "invalid corpus observation time"})],
                    plant=False,
                )
        self.assertEqual(ctx.exception.code, 1)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["case"], "threshold-7999")
        self.assertEqual(payload["phase"], "consumer")
        self.assertEqual(payload["observed"], {"error": "invalid corpus observation time"})

        # Undetected --plant exits with distinct code 2.
        buf2 = io.StringIO()
        with contextlib.redirect_stderr(buf2):
            with self.assertRaises(SystemExit) as ctx2:
                bd.verify_consumer_observations(
                    [record],
                    [bd.encode({"id": "threshold-7999", "fresh": True, "decisions": []})],
                    plant=True,
                )
        self.assertEqual(ctx2.exception.code, 2)
        payload2 = json.loads(buf2.getvalue())
        self.assertEqual(payload2["case"], "threshold-7999")
        self.assertEqual(payload2["phase"], "plant")
        self.assertFalse(payload2["observed"]["discrepancyDetected"])

        # Missing observation attributes count mismatch to the first missing case ID.
        sample2 = bd.case("threshold-8000", [(29, bd.FIRST_EPIC, "compute", 80000)])
        record2 = {
            "id": sample2["id"],
            "inputs": sample2,
            "expected": {"consumer": {"fresh": True, "decisions": []}},
        }
        buf3 = io.StringIO()
        with contextlib.redirect_stderr(buf3):
            with self.assertRaises(SystemExit) as ctx3:
                bd.verify_consumer_observations(
                    [record, record2],
                    [bd.encode({"id": "threshold-7999", "fresh": True, "decisions": []})],
                    plant=False,
                )
        self.assertEqual(ctx3.exception.code, 1)
        payload3 = json.loads(buf3.getvalue())
        self.assertEqual(payload3["case"], "threshold-8000")

    def test_verify_distinguishes_bool_from_int_and_swapped_daily_doc_rows(self) -> None:
        sample = bd.case("subcent-daily-zero", [(28, bd.FIRST_EPIC, "compute", 4), (29, bd.FIRST_EPIC, "compute", 4)])
        expected_ledger, _ = bd.oracle(sample)
        record = {"id": sample["id"], "inputs": sample}

        # 1 vs True must never compare equal in canonical JSON comparison.
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            with self.assertRaises(SystemExit) as ctx:
                bd.verify("publisher", record, {"provisional": True}, {"provisional": 1})
        self.assertEqual(ctx.exception.code, 1)

        # Swapping rows between two daily documents must fail closed.
        swapped = json.loads(bd.encode(expected_ledger))
        swapped["dailyDocs"][0]["rows"], swapped["dailyDocs"][1]["rows"] = (
            swapped["dailyDocs"][1]["rows"],
            swapped["dailyDocs"][0]["rows"],
        )
        buf2 = io.StringIO()
        with contextlib.redirect_stderr(buf2):
            with self.assertRaises(SystemExit) as ctx2:
                bd.verify("publisher", record, expected_ledger, swapped)
        self.assertEqual(ctx2.exception.code, 1)
        self.assertEqual(json.loads(buf2.getvalue())["case"], "subcent-daily-zero")


if __name__ == "__main__":
    unittest.main()
