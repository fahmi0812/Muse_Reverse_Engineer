"""Deterministic Mock WorkerAdapter for testing 1..100 workers and ResourceReaper."""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
import tempfile
import time
from typing import Iterable

from muse_re.core.schemas import (
    BrowserTabHandle,
    FactProof,
    SpeculationRejected,
    SwarmTask,
    WorkerHandle,
    WorkerResult,
)
from muse_re.engine.fact_gate import validate_claim


class DeterministicMockAdapter:
    """Simulates swarm workers with real temp dirs and tracked browser tabs."""

    def __init__(
        self,
        *,
        workspace: str | Path | None = None,
        latency_s: float = 0.002,
        inject_speculation: bool | Iterable[int] = False,
        inject_failure: bool | Iterable[int] = False,
        open_tabs_per_worker: int = 1,
        fail_mode: str = "raise",
    ) -> None:
        self.workspace = Path(workspace).resolve() if workspace is not None else None
        self.latency_s = max(0.0, float(latency_s))
        self.inject_speculation = (
            set(inject_speculation)
            if isinstance(inject_speculation, Iterable)
            and not isinstance(inject_speculation, (str, bytes))
            else bool(inject_speculation)
        )
        self.inject_failure = (
            set(inject_failure)
            if isinstance(inject_failure, Iterable)
            and not isinstance(inject_failure, (str, bytes))
            else bool(inject_failure)
        )
        self.open_tabs_per_worker = max(0, int(open_tabs_per_worker))
        self.fail_mode = fail_mode
        self.created_tabs: list[BrowserTabHandle] = []
        self.created_temp_dirs: list[str] = []

    def _should_trigger(self, flag: bool | set[int], shard_index: int) -> bool:
        if isinstance(flag, set):
            return shard_index in flag
        return bool(flag)

    async def execute_task(self, task: SwarmTask, handle: WorkerHandle) -> WorkerResult:
        t0 = time.monotonic()

        for idx in range(self.open_tabs_per_worker):
            tab = BrowserTabHandle(
                tab_id=f"tab-{handle.worker_id}-{idx}",
                url=f"mock://task/{task.task_id}",
                context_id=f"ctx-{handle.worker_id}",
                closed=False,
            )
            handle.browser_tabs.append(tab)
            self.created_tabs.append(tab)

        tdir = tempfile.mkdtemp(prefix=f"muse_mock_{handle.worker_id}_")
        handle.temp_dirs.append(tdir)
        self.created_temp_dirs.append(tdir)

        if self.latency_s > 0:
            await asyncio.sleep(self.latency_s)

        if self._should_trigger(self.inject_failure, task.shard_index):
            if self.fail_mode == "return_fail":
                return WorkerResult(
                    worker_id=handle.worker_id,
                    task_id=task.task_id,
                    route_id=task.route_id,
                    success=False,
                    exit_code=1,
                    stderr=f"Injected failure on shard {task.shard_index}",
                    taint_state=task.taint_state,
                    duration_s=round(time.monotonic() - t0, 6),
                )
            raise RuntimeError(f"Injected transient failure on shard {task.shard_index}")

        facts: list[FactProof] = []
        rejected: list[SpeculationRejected] = []

        if self._should_trigger(self.inject_speculation, task.shard_index):
            raw_spec = {
                "claim": f"Speculative unverified claim on shard {task.shard_index}",
                "kind": "command_output",
                "worker_id": handle.worker_id,
                "proof_id": f"spec-{task.task_id}",
                "command": "mock_probe",
                "output_snippet": "forged output",
                "stdout_sha256": "0" * 64,
            }
            ws = self.workspace or Path(tdir)
            outcome = validate_claim(raw_spec, ws, raw_stdout="actual different output")
            if isinstance(outcome, SpeculationRejected):
                rejected.append(outcome)
            else:
                facts.append(outcome)

            return WorkerResult(
                worker_id=handle.worker_id,
                task_id=task.task_id,
                route_id=task.route_id,
                success=len(rejected) == 0,
                exit_code=0 if len(rejected) == 0 else 2,
                facts=facts,
                rejected=rejected,
                stdout="forged output",
                taint_state=task.taint_state,
                duration_s=round(time.monotonic() - t0, 6),
            )

        stdout_text = f"mock_ok task={task.task_id} shard={task.shard_index} goal={task.goal[:60]}"
        stdout_sha = hashlib.sha256(stdout_text.encode("utf-8")).hexdigest()

        if self.workspace and task.target_paths:
            for rel_p in task.target_paths[:2]:
                target_file = (self.workspace / rel_p).resolve()
                try:
                    target_file.relative_to(self.workspace)
                except ValueError:
                    continue
                if target_file.is_file():
                    lines = target_file.read_text(encoding="utf-8", errors="replace").splitlines()
                    if lines:
                        outcome = validate_claim(
                            {
                                "claim": f"Berkas `{rel_p}` terverifikasi ({len(lines)} baris) oleh {handle.worker_id}",
                                "kind": "code_span",
                                "worker_id": handle.worker_id,
                                "proof_id": f"proof-{task.task_id}-{len(facts)}",
                                "file_path": rel_p,
                                "line_start": 1,
                                "line_end": min(len(lines), 5),
                                "snippet": "\n".join(lines[:5]),
                                "taint_state": task.taint_state,
                            },
                            self.workspace,
                        )
                        if isinstance(outcome, FactProof):
                            facts.append(outcome)
                        else:
                            rejected.append(outcome)

        if not facts:
            ws = self.workspace or Path(tdir)
            outcome = validate_claim(
                {
                    "claim": f"Shard {task.shard_index} selesai untuk: {task.goal[:80]}",
                    "kind": "command_output",
                    "worker_id": handle.worker_id,
                    "proof_id": f"proof-{task.task_id}",
                    "command": f"mock-worker --shard {task.shard_index}",
                    "output_snippet": stdout_text,
                    "stdout_sha256": stdout_sha,
                    "taint_state": task.taint_state,
                },
                ws,
                raw_stdout=stdout_text,
            )
            if isinstance(outcome, FactProof):
                facts.append(outcome)
            else:
                rejected.append(outcome)

        return WorkerResult(
            worker_id=handle.worker_id,
            task_id=task.task_id,
            route_id=task.route_id,
            success=True,
            exit_code=0,
            facts=facts,
            rejected=rejected,
            stdout=stdout_text,
            taint_state=task.taint_state,
            duration_s=round(time.monotonic() - t0, 6),
        )
