"""Tests for 60 & 100-worker elastic parallel swarm execution (`SwarmSupervisor`)."""

from __future__ import annotations

from pathlib import Path
import tempfile
import time
import unittest

from muse_re.swarm.adapters.mock_adapter import DeterministicMockAdapter
from muse_re.swarm.supervisor import SwarmSupervisor


class TestSwarmScale100(unittest.TestCase):
    def _run_scale(self, workers: int) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "target.py").write_text(
                "def compute(x: int) -> int:\n    return x * 2\n",
                encoding="utf-8",
            )
            adapter = DeterministicMockAdapter(
                workspace=ws,
                latency_s=0.002,
                open_tabs_per_worker=1,
            )
            supervisor = SwarmSupervisor(ws, persist_memory=True)

            t0 = time.monotonic()
            res = supervisor.run(
                f"Scale test {workers} workers",
                adapter,
                target_paths=["target.py"],
                requested_workers=workers,
                repo_metrics={"file_count": 10, "dep_depth": 2, "domain_count": 2, "risk_weight": 5},
            )
            elapsed = time.monotonic() - t0

            self.assertLess(elapsed, 5.0, f"{workers} workers took {elapsed:.3f}s (>= 5s)")
            self.assertEqual(len(res.worker_results), workers)
            self.assertTrue(all(r.success for r in res.worker_results))
            self.assertIsNotNone(res.ledger)
            assert res.ledger is not None
            self.assertLessEqual(res.ledger.digest_bytes, 8192)
            self.assertGreaterEqual(len(res.ledger.confirmed_facts), 1)
            self.assertEqual(sum(r.tabs_closed for r in res.reclaim_reports), workers)
            self.assertTrue(all(tab.closed for tab in adapter.created_tabs))
            self.assertEqual(
                sum(1 for d in adapter.created_temp_dirs if Path(d).exists()),
                0,
            )

    def test_swarm_60_workers_parallel(self) -> None:
        self._run_scale(60)

    def test_swarm_100_workers_parallel(self) -> None:
        self._run_scale(100)


if __name__ == "__main__":
    unittest.main()
