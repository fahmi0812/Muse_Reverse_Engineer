"""SwarmSupervisor & WaveCoordinator for `muse-re` full autonomous execution."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from muse_re.core.complexity_scaler import SwarmPlan, score_and_plan
from muse_re.core.config_loader import load_autonomy_config, load_swarm_limits
from muse_re.core.predictive_planner import PredictivePlanner
from muse_re.core.schemas import (
    EvaluationVerdict,
    FactProof,
    PredictivePlan,
    ReclaimReport,
    SpeculationRejected,
    SwarmTask,
    VerifiedFactLedger,
    WorkerResult,
)
from muse_re.engine.evaluator import IndependentEvaluator
from muse_re.engine.fact_gate import validate_claim
from muse_re.engine.friendly_presenter import FriendlyPresenter
from muse_re.engine.reducer import reduce_wave
from muse_re.memory import l1_state, l2_ledger
from muse_re.security.taint_guard import TAINT_CLEAN, compute_authoritative_taint
from muse_re.security.telemetry_audit import TelemetryAuditLogger
from muse_re.swarm.adapters.base import WorkerAdapter
from muse_re.swarm.pool import AsyncSwarmPool, ReclaimCallback
from muse_re.swarm.reaper import ResourceReaper


@dataclass(slots=True)
class SwarmRunResult:
    """Complete verified outcome of a `SwarmSupervisor` run."""

    goal: str
    predictive_plan: PredictivePlan
    swarm_plan: SwarmPlan
    waves_executed: int
    worker_results: list[WorkerResult] = field(default_factory=list)
    validated_proofs: list[FactProof] = field(default_factory=list)
    rejected_claims: list[SpeculationRejected] = field(default_factory=list)
    ledger: VerifiedFactLedger | None = None
    verdicts: list[EvaluationVerdict] = field(default_factory=list)
    reclaim_reports: list[ReclaimReport] = field(default_factory=list)
    friendly_summary: str = ""
    pivots: list[dict[str, Any]] = field(default_factory=list)
    stopped_early: bool = False
    taint_state: str = TAINT_CLEAN

    def to_dict(self) -> dict[str, Any]:
        return {
            "goal": self.goal,
            "predictive_plan": self.predictive_plan.to_dict(),
            "swarm_plan": self.swarm_plan.to_dict(),
            "waves_executed": self.waves_executed,
            "worker_results": [r.to_dict() for r in self.worker_results],
            "validated_proofs": [p.to_dict() for p in self.validated_proofs],
            "rejected_claims": [r.to_dict() for r in self.rejected_claims],
            "ledger": self.ledger.to_dict() if self.ledger else None,
            "verdicts": [v.to_dict() for v in self.verdicts],
            "reclaim_reports": [r.to_dict() for r in self.reclaim_reports],
            "friendly_summary": self.friendly_summary,
            "pivots": list(self.pivots),
            "stopped_early": self.stopped_early,
            "taint_state": self.taint_state,
        }


class WaveCoordinator:
    """Slices tasks into bounded waves (`wave_size <= 25`) for elastic execution."""

    def __init__(self, max_wave_size: int = 25) -> None:
        self.max_wave_size = max(1, min(25, int(max_wave_size)))

    def split_waves(
        self,
        tasks: Sequence[SwarmTask],
        *,
        wave_size: int | None = None,
    ) -> list[list[SwarmTask]]:
        effective_size = max(
            1, min(self.max_wave_size, int(wave_size or self.max_wave_size))
        )
        task_list = list(tasks)
        return [
            task_list[i : i + effective_size]
            for i in range(0, len(task_list), effective_size)
        ]


class SwarmSupervisor:
    """End-to-end orchestrator: Plan -> Scale -> Waves -> Pool/Reaper -> FactGate -> Reduce -> Eval -> Present."""

    def __init__(
        self,
        workspace: str | Path,
        *,
        planner: PredictivePlanner | None = None,
        reaper: ResourceReaper | None = None,
        evaluator: IndependentEvaluator | None = None,
        presenter: FriendlyPresenter | None = None,
        stop_file: str | Path | None = None,
        persist_memory: bool = True,
    ) -> None:
        self.workspace = Path(workspace).resolve()
        self.limits = load_swarm_limits(self.workspace)
        self.autonomy = load_autonomy_config(self.workspace)

        pivot_threshold = int(self.autonomy.get("auto_pivot_after_failures", 3))
        self.planner = planner or PredictivePlanner(
            auto_pivot_after_failures=pivot_threshold
        )
        self.reaper = reaper or ResourceReaper()
        self.evaluator = evaluator or IndependentEvaluator(self.workspace)
        self.presenter = presenter or FriendlyPresenter()
        self.stop_file = (
            Path(stop_file)
            if stop_file is not None
            else (self.workspace / ".muse-cipher" / "STOP")
        )
        self.persist_memory = persist_memory
        self.telemetry = TelemetryAuditLogger(self.workspace)
        self.wave_coordinator = WaveCoordinator(
            max_wave_size=min(25, int(self.limits.get("wave_size", 25)))
        )

    def _should_stop(self) -> bool:
        return self.stop_file.exists()

    def _build_default_tasks(
        self,
        goal: str,
        swarm_plan: SwarmPlan,
        route_id: str,
        target_paths: Sequence[str],
    ) -> list[SwarmTask]:
        count = swarm_plan.allocated_workers
        paths = list(target_paths)
        tasks: list[SwarmTask] = []
        timeout_s = float(self.limits.get("worker_timeout_s", 30.0))
        for idx in range(count):
            shard_paths = [paths[idx % len(paths)]] if paths else []
            tasks.append(
                SwarmTask(
                    task_id=f"task-{idx + 1:03d}",
                    goal=goal,
                    shard_index=idx,
                    target_paths=shard_paths,
                    route_id=route_id,
                    taint_state=TAINT_CLEAN,
                    timeout_s=timeout_s,
                )
            )
        return tasks

    def _validate_worker_result(
        self,
        result: WorkerResult,
        max_snippet_bytes: int,
    ) -> tuple[list[FactProof], list[SpeculationRejected]]:
        accepted: list[FactProof] = []
        rejected: list[SpeculationRejected] = list(result.rejected)

        for rej in result.rejected:
            if self.persist_memory:
                try:
                    l1_state.append_dead_end(
                        self.workspace,
                        rej.claim,
                        rej.reason,
                        status="speculation_rejected",
                        route_id=result.route_id or rej.worker_id,
                        timestamp_utc=rej.timestamp_utc,
                    )
                except OSError:
                    pass

        for proof in result.facts:
            if proof.file_path:
                kind = (
                    "media_metadata"
                    if (proof.stdout_sha256 and not proof.command)
                    else "code_span"
                )
            else:
                kind = "command_output"

            raw_claim = {
                "claim": proof.claim,
                "kind": kind,
                "worker_id": proof.worker_id or result.worker_id,
                "proof_id": proof.fact_id,
                "timestamp_utc": proof.timestamp_utc,
                "file_path": proof.file_path,
                "line_start": proof.line_start,
                "line_end": proof.line_end,
                "snippet": proof.snippet,
                "command": proof.command,
                "exit_code": proof.exit_code,
                "stdout_sha256": proof.stdout_sha256,
                "taint_state": proof.taint_state,
            }
            raw_stdout = result.stdout if kind == "command_output" else None
            outcome = validate_claim(
                raw_claim,
                self.workspace,
                raw_stdout=raw_stdout,
                max_snippet_bytes=max_snippet_bytes,
                l1_store=l1_state if self.persist_memory else None,
            )
            if isinstance(outcome, FactProof):
                accepted.append(outcome)
            else:
                rejected.append(outcome)

        return accepted, rejected

    async def run_async(
        self,
        goal: str,
        adapter: WorkerAdapter,
        *,
        tasks: Sequence[SwarmTask] | None = None,
        target_paths: Sequence[str] = (),
        requested_workers: str | int = "auto",
        task_spec: Mapping[str, Any] | None = None,
        repo_metrics: Mapping[str, Any] | None = None,
        on_worker_reclaimed: ReclaimCallback | None = None,
        adapter_factory: Callable[[str], WorkerAdapter] | None = None,
    ) -> SwarmRunResult:
        """Execute full predictive swarm run asynchronously."""
        dead_ends: list[str] = []
        if self.persist_memory:
            try:
                dead_ends = [
                    str(item.get("route_id") or item.get("hypothesis") or "")
                    for item in l1_state.read_dead_ends(self.workspace)
                    if item.get("status") == "dead_end"
                ]
            except OSError:
                dead_ends = []

        plan = self.planner.plan(
            goal,
            dead_ends=dead_ends,
            repo_metrics=dict(repo_metrics) if repo_metrics else None,
        )
        swarm_plan = score_and_plan(
            task_spec,
            repo_metrics,
            requested_workers=requested_workers,
            limits=self.limits,
        )

        max_concurrency = min(
            int(self.limits.get("max_concurrent_procs", 24)),
            swarm_plan.max_concurrent_procs,
        )
        timeout_s = float(self.limits.get("worker_timeout_s", 30.0))
        max_snippet_bytes = int(self.limits.get("max_snippet_bytes", 1536))
        max_digest_bytes = int(self.limits.get("max_digest_bytes", 8192))

        pool = AsyncSwarmPool(
            max_concurrency=max_concurrency,
            default_timeout_s=timeout_s,
            max_retries=1,
            reaper=self.reaper,
            on_worker_reclaimed=on_worker_reclaimed,
        )

        active_tasks = (
            list(tasks)
            if tasks is not None
            else self._build_default_tasks(
                goal, swarm_plan, plan.selected_route.route_id, target_paths
            )
        )
        waves = self.wave_coordinator.split_waves(
            active_tasks, wave_size=swarm_plan.wave_size
        )

        all_results: list[WorkerResult] = []
        all_proofs: list[FactProof] = []
        all_rejected: list[SpeculationRejected] = []
        all_reclaims: list[ReclaimReport] = []
        route_failures: dict[str, int] = {}
        pivots: list[dict[str, Any]] = []
        stopped_early = False
        waves_executed = 0

        for wave_idx, wave_tasks in enumerate(waves, start=1):
            if self._should_stop():
                stopped_early = True
                break

            max_route_attempts = self.planner.auto_pivot_after_failures * (
                len(plan.candidate_routes) + 1
            )
            wave_results: list[WorkerResult] = []

            for _attempt in range(max_route_attempts):
                active_route_id = plan.selected_route.route_id
                cur_adapter = (
                    adapter_factory(active_route_id)
                    if adapter_factory is not None
                    else adapter
                )
                tagged_tasks = [
                    SwarmTask(
                        task_id=t.task_id,
                        goal=t.goal,
                        shard_index=t.shard_index,
                        target_paths=list(t.target_paths),
                        command=list(t.command),
                        route_id=active_route_id,
                        taint_state=t.taint_state,
                        timeout_s=t.timeout_s,
                        metadata=dict(t.metadata),
                    )
                    for t in wave_tasks
                ]

                wave_results = await pool.run_wave(tagged_tasks, cur_adapter)
                wave_failed = bool(wave_results) and all(
                    not r.success for r in wave_results
                )
                if not wave_failed:
                    break

                # Count route failure and trigger Auto-Pivot at threshold (>= 3x).
                fail_count = route_failures.get(active_route_id, 0) + 1
                route_failures[active_route_id] = fail_count
                reason = wave_results[0].stderr or "wave_failed_all_workers"

                if fail_count >= plan.auto_pivot_threshold and self.persist_memory:
                    try:
                        l1_state.append_dead_end(
                            self.workspace,
                            active_route_id,
                            reason,
                            status="dead_end",
                            route_id=active_route_id,
                        )
                    except OSError:
                        pass

                prev_route = plan.selected_route.route_id
                plan = self.planner.pivot_on_failure(
                    plan,
                    failed_route_id=active_route_id,
                    reason=reason,
                    failure_count=fail_count,
                )
                if plan.selected_route.route_id != prev_route:
                    pivots.append(
                        {
                            "wave": wave_idx,
                            "from_route": prev_route,
                            "to_route": plan.selected_route.route_id,
                            "failure_count": fail_count,
                        }
                    )
                else:
                    # Not pivoted yet; keep trying same route until threshold.
                    continue

            waves_executed += 1
            all_results.extend(wave_results)
            for res in wave_results:
                if res.reclaim_report is not None:
                    all_reclaims.append(res.reclaim_report)
                acc, rej = self._validate_worker_result(res, max_snippet_bytes)
                all_proofs.extend(acc)
                all_rejected.extend(rej)

        ledger = reduce_wave(
            all_proofs,
            max_digest_bytes=max_digest_bytes,
            wave_id=waves_executed or 1,
        )
        verdicts = self.evaluator.evaluate(ledger, workspace=self.workspace)

        if self.persist_memory:
            try:
                for p in ledger.confirmed_facts:
                    l2_ledger.append_fact_proof(self.workspace, p)
                for v in verdicts:
                    l2_ledger.append_verdict(self.workspace, v)
                self.telemetry.record_event(
                    "swarm_run",
                    {
                        "goal": goal[:120],
                        "workers": swarm_plan.allocated_workers,
                        "waves": waves_executed,
                        "facts": len(ledger.confirmed_facts),
                        "rejected": len(all_rejected),
                        "pivots": len(pivots),
                    },
                )
            except OSError:
                pass

        taint_state = compute_authoritative_taint(
            ledger.taint_state,
            *(r.taint_state for r in all_results),
        )
        friendly_summary = self.presenter.present_run_summary(
            goal=goal,
            ledger=ledger,
            verdicts=verdicts,
            reclaim_reports=all_reclaims,
            swarm_plan=swarm_plan,
            rejected_count=len(all_rejected),
            extra_notes=(
                f"Auto-pivot dilakukan {len(pivots)}x untuk menghindari rute buntu."
                if pivots
                else ""
            ),
        )

        return SwarmRunResult(
            goal=goal,
            predictive_plan=plan,
            swarm_plan=swarm_plan,
            waves_executed=waves_executed,
            worker_results=all_results,
            validated_proofs=all_proofs,
            rejected_claims=all_rejected,
            ledger=ledger,
            verdicts=verdicts,
            reclaim_reports=all_reclaims,
            friendly_summary=friendly_summary,
            pivots=pivots,
            stopped_early=stopped_early,
            taint_state=taint_state,
        )

    def run(
        self,
        goal: str,
        adapter: WorkerAdapter,
        **kwargs: Any,
    ) -> SwarmRunResult:
        """Synchronous convenience wrapper around `run_async`."""
        return asyncio.run(self.run_async(goal, adapter, **kwargs))
