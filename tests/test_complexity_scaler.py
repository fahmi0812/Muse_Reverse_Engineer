"""Tests for Elastic Complexity Scaler (`muse_re.core.complexity_scaler`)."""

from __future__ import annotations

import unittest

from muse_re.core.complexity_scaler import compute_complexity_score, score_and_plan


class TestComplexityScaler(unittest.TestCase):
    def test_auto_scaling_across_complexity_range_1_to_100(self) -> None:
        low_plan = score_and_plan(
            {"file_count": 2, "dep_depth": 1, "domain_count": 1, "risk_weight": 0},
            None,
            requested_workers="auto",
        )
        self.assertEqual(low_plan.mode, "auto")
        self.assertGreaterEqual(low_plan.allocated_workers, 1)
        self.assertLessEqual(low_plan.allocated_workers, 4)

        med_plan = score_and_plan(
            {"file_count": 18, "dep_depth": 3, "domain_count": 2, "risk_weight": 5},
            None,
            requested_workers="auto",
        )
        self.assertGreaterEqual(med_plan.allocated_workers, 21)
        self.assertLessEqual(med_plan.allocated_workers, 60)

        high_plan = score_and_plan(
            {"file_count": 50, "dep_depth": 8, "domain_count": 6, "risk_weight": 20},
            None,
            requested_workers="auto",
        )
        self.assertEqual(high_plan.complexity_score, 100)
        self.assertEqual(high_plan.allocated_workers, 100)

    def test_custom_60_and_100_accepted(self) -> None:
        p60 = score_and_plan(None, {"file_count": 5}, requested_workers=60)
        self.assertEqual(p60.mode, "custom")
        self.assertEqual(p60.allocated_workers, 60)
        self.assertEqual(p60.waves, 3)

        p100 = score_and_plan(None, {"file_count": 5}, requested_workers=100)
        self.assertEqual(p100.mode, "custom")
        self.assertEqual(p100.allocated_workers, 100)
        self.assertEqual(p100.waves, 4)

    def test_rejects_0_and_101_and_invalid_values(self) -> None:
        for bad in (0, -5, 101, True, "invalid"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    score_and_plan(None, None, requested_workers=bad)  # type: ignore[arg-type]

    def test_complexity_score_is_clamped_0_to_100(self) -> None:
        self.assertEqual(compute_complexity_score({}, {}), 0)
        self.assertEqual(
            compute_complexity_score(
                {"file_count": 999, "dep_depth": 99, "domain_count": 99, "risk_weight": 99},
                None,
            ),
            100,
        )


if __name__ == "__main__":
    unittest.main()
