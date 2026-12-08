"""Tests for Deep Predictive Path Planner + Auto-Pivot (`muse_re.core.predictive_planner`)."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from muse_re.core.predictive_planner import PredictivePlanner, score_route
from muse_re.core.schemas import CandidateRoute, SwarmTask, WorkerHandle, WorkerResult
from muse_re.swarm.adapters.mock_adapter import DeterministicMockAdapter
from muse_re.swarm.supervisor import SwarmSupervisor


class _RouteAwareAdapter:
    """Fails on the first route 3 times, then succeeds on the pivoted route."""

    def __init__(self, workspace: Path, fail_route_id: str) -> None:
        self.fail_route_id = fail_route_id
        self.delegate = DeterministicMockAdapter(workspace=workspace, latency_s=0.001)

    async def execute_task(self, task: SwarmTask, handle: WorkerHandle) -> WorkerResult:
        if task.route_id == self.fail_route_id:
            return WorkerResult(
                worker_id=handle.worker_id,
                task_id=task.task_id,
                route_id=task.route_id,
                success=False,
                exit_code=1,
                stderr="simulated route failure",
            )
        return await self.delegate.execute_task(task, handle)


class TestPredictivePlanner(unittest.TestCase):
    def test_ranks_fastest_verified_route_and_skips_dead_ends(self) -> None:
        slow = CandidateRoute("r-slow", "Slow", "slow", estimated_wall_time_s=20.0, parallel_factor=1.0, verification_strength=0.9)
        fast = CandidateRoute("r-fast", "Fast", "fast", estimated_wall_time_s=2.0, parallel_factor=10.0, verification_strength=0.95)
        self.assertGreater(score_route(fast), score_route(slow))

        planner = PredictivePlanner(auto_pivot_after_failures=3)
        plan = planner.plan("test goal", candidates=[slow, fast])
        self.assertEqual(plan.selected_route.route_id, "r-fast")

        plan_avoid = planner.plan("test goal", candidates=[slow, fast], dead_ends=["r-fast"])
        self.assertEqual(plan_avoid.selected_route.route_id, "r-slow")

    def test_auto_pivot_triggers_at_3_failures_and_synthesizes_recovery_when_exhausted(self) -> None:
        planner = PredictivePlanner(auto_pivot_after_failures=3)
        r1 = CandidateRoute("r1", "R1", "s1", estimated_wall_time_s=1.0, parallel_factor=8.0, verification_strength=0.95)
        r2 = CandidateRoute("r2", "R2", "s2", estimated_wall_time_s=2.0, parallel_factor=4.0, verification_strength=0.9)
        plan = planner.plan("goal", candidates=[r1, r2])

        # Failures 1 and 2 do not pivot yet
        plan = planner.pivot_on_failure(plan, "r1", "err1", failure_count=1)
        self.assertEqual(plan.selected_route.route_id, "r1")
        plan = planner.pivot_on_failure(plan, "r1", "err2", failure_count=2)
        self.assertEqual(plan.selected_route.route_id, "r1")

        # Failure 3 triggers auto-pivot to r2
        plan = planner.pivot_on_failure(plan, "r1", "err3", failure_count=3)
        self.assertEqual(plan.selected_route.route_id, "r2")
        self.assertIn("r1", plan.dead_end_routes)

        # Exhausting r2 synthesizes autonomous recovery route (never stalls)
        plan = planner.pivot_on_failure(plan, "r2", "err-r2", failure_count=3)
        self.assertTrue(plan.selected_route.route_id.startswith("route-recovery-"))

    def test_swarm_supervisor_auto_pivots_after_3_route_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "mod.py").write_text("x = 42\n", encoding="utf-8")
            supervisor = SwarmSupervisor(ws)
            initial_plan = supervisor.planner.plan("pivot test", repo_metrics={"file_count": 5})
            bad_route = initial_plan.selected_route.route_id

            adapter = _RouteAwareAdapter(ws, fail_route_id=bad_route)
            res = supervisor.run(
                "pivot test",
                adapter,
                target_paths=["mod.py"],
                requested_workers=2,
                repo_metrics={"file_count": 5},
            )
            self.assertEqual(len(res.pivots), 1)
            self.assertEqual(res.pivots[0]["from_route"], bad_route)
            self.assertNotEqual(res.predictive_plan.selected_route.route_id, bad_route)
            self.assertGreater(len(res.validated_proofs), 0)

    def test_swarm_supervisor_exhausts_all_candidate_routes_and_recovers(self) -> None:
        class _RecoveryOnlyAdapter:
            def __init__(self, workspace: Path) -> None:
                self.delegate = DeterministicMockAdapter(workspace=workspace, latency_s=0.001)
                self.seen_routes: list[str] = []

            async def execute_task(self, task: SwarmTask, handle: WorkerHandle) -> WorkerResult:
                self.seen_routes.append(task.route_id)
                if not task.route_id.startswith("route-recovery-"):
                    return WorkerResult(
                        worker_id=handle.worker_id,
                        task_id=task.task_id,
                        route_id=task.route_id,
                        success=False,
                        exit_code=1,
                        stderr=f"failed {task.route_id}",
                    )
                return await self.delegate.execute_task(task, handle)

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "mod.py").write_text("x = 42\n", encoding="utf-8")
            supervisor = SwarmSupervisor(ws, persist_memory=False)
            initial_plan = supervisor.planner.plan("exhaust all routes", repo_metrics={"file_count": 5})
            expected_pivots = len(initial_plan.candidate_routes)

            adapter = _RecoveryOnlyAdapter(ws)
            res = supervisor.run(
                "exhaust all routes",
                adapter,
                target_paths=["mod.py"],
                requested_workers=1,
                repo_metrics={"file_count": 5},
            )
            self.assertEqual(len(res.pivots), expected_pivots)
            self.assertTrue(res.predictive_plan.selected_route.route_id.startswith("route-recovery-"))
            self.assertGreater(len(res.validated_proofs), 0)


if __name__ == "__main__":
    unittest.main()
