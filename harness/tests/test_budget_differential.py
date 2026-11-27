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
            "subcent-daily-zero",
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
            "year-turn",
            "empty-new-month",
            "fresh-exact-48h",
            "stale-snapshot",
            "fresh-exact-skew",
            "future-skew",
            "other-installation",
            "currency-mismatch",
            "missing-required-epic",
            "raise-without-approval",
            "raise-self-approval",
            "raise-approved",
        ):
            self.assertIn(required, ids)

    def test_oracle_exact_boundaries(self) -> None:
        by_id = {s["id"]: s for s in bd.scenarios(144, 0)}

        # Sub-cent daily values round to 0 daily, but monthly ROUND_CEILING yields 1 cent.
        src, cons = bd.oracle(by_id["subcent-daily-zero"])
        self.assertEqual(src["daily"], [[29, bd.FIRST_EPIC, "compute", 0], [30, bd.FIRST_EPIC, "compute", 0]])
        self.assertEqual(src["totalCents"], 1)
        self.assertEqual(cons["decisions"][0]["spentCents"], 1)

        # Negative net credit preserves negative MTD total while clamping consumer spend to 0.
        src, cons = bd.oracle(by_id["net-credit-clamped"])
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

        # Exact freshness and skew boundaries.
        self.assertTrue(bd.oracle(by_id["fresh-exact-48h"])[1]["fresh"])
        self.assertFalse(bd.oracle(by_id["stale-snapshot"])[1]["fresh"])
        self.assertTrue(bd.oracle(by_id["fresh-exact-skew"])[1]["fresh"])
        self.assertFalse(bd.oracle(by_id["future-skew"])[1]["fresh"])

        # Currency mismatch and foreign installation reject snapshot.
        self.assertEqual(bd.oracle(by_id["currency-mismatch"])[1], {"snapshotRejected": True})
        self.assertEqual(bd.oracle(by_id["other-installation"])[1], {"snapshotRejected": True})

        # Year turn resets spend and marks provisional true.
        _, cons = bd.oracle(by_id["year-turn"])
        self.assertEqual(cons["decisions"][0]["spentCents"], 0)
        self.assertEqual(cons["decisions"][0]["state"], "ok")
        self.assertTrue(cons["decisions"][0]["provisional"])

        # Four-eyes raise approval states.
        self.assertEqual(
            bd.oracle(by_id["raise-without-approval"])[1],
            {"declarationErrors": ["budget-raise-approval-missing"] * len(bd.SORTED_EPICS)},
        )
        self.assertEqual(
            bd.oracle(by_id["raise-self-approval"])[1],
            {"declarationErrors": ["budget-raise-self-approval"] * len(bd.SORTED_EPICS)},
        )
        _, cons = bd.oracle(by_id["raise-approved"])
        self.assertTrue(cons["fresh"])
        self.assertEqual(cons["decisions"][0]["state"], "ok")

    def test_verify_reports_case_id_and_inputs_on_discrepancy(self) -> None:
        sample = bd.case("threshold-7999", [(30, bd.FIRST_EPIC, "compute", 79990)])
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


if __name__ == "__main__":
    unittest.main()
