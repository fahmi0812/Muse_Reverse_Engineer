"""Bounded AsyncSwarmPool with Immediate Resource Reaper for `muse-re`."""

from __future__ import annotations

import asyncio
import inspect
import time
from typing import Any, Callable, Sequence

from muse_re.core.schemas import (
    ReclaimReport,
    SwarmTask,
    WorkerHandle,
    WorkerResult,
)
from muse_re.security.scrubber import scrub_text
from muse_re.swarm.adapters.base import WorkerAdapter
from muse_re.swarm.reaper import ResourceReaper

ReclaimCallback = Callable[[str, ReclaimReport], Any]


class AsyncSwarmPool:
    """Executes sharded `SwarmTask`s under bounded concurrency with per-worker teardown."""

    def __init__(
        self,
        *,
        max_concurrency: int = 24,
        default_timeout_s: float = 30.0,
        max_retries: int = 1,
        reaper: ResourceReaper | None = None,
        on_worker_reclaimed: ReclaimCallback | None = None,
    ) -> None:
        self.max_concurrency = max(1, int(max_concurrency))
        self.default_timeout_s = max(0.1, float(default_timeout_s))
        self.max_retries = max(0, int(max_retries))
        self.reaper = reaper or ResourceReaper()
        self.on_worker_reclaimed = on_worker_reclaimed

    async def _run_single_worker(
        self,
        semaphore: asyncio.Semaphore,
        worker_index: int,
        task: SwarmTask,
        adapter: WorkerAdapter,
        *,
        timeout_s: float,
        reclaim_cb: ReclaimCallback | None,
    ) -> WorkerResult:
        worker_id = f"w-{worker_index:03d}-{task.task_id}"
        effective_timeout = float(task.timeout_s or timeout_s)
        last_exc: Exception | None = None
        final_result: WorkerResult | None = None
        last_report: ReclaimReport | None = None
        t0 = time.monotonic()

        async with semaphore:
            for attempt in range(self.max_retries + 1):
                handle = WorkerHandle(
                    worker_id=worker_id,
                    task_id=task.task_id,
                    started_at_monotonic=time.monotonic(),
                )
                last_exc = None
                try:
                    final_result = await asyncio.wait_for(
                        adapter.execute_task(task, handle),
                        timeout=effective_timeout,
                    )
                except Exception as exc:
                    last_exc = exc
                finally:
                    last_report = await self.reaper.reclaim_async(handle)
                    if reclaim_cb is not None:
                        cb_out = reclaim_cb(worker_id, last_report)
                        if inspect.isawaitable(cb_out):
                            await cb_out

                if last_exc is None and final_result is not None:
                    final_result.reclaim_report = last_report
                    return final_result

                if attempt < self.max_retries:
                    await asyncio.sleep(0.01)

        return WorkerResult(
            worker_id=worker_id,
            task_id=task.task_id,
            route_id=task.route_id,
            success=False,
            exit_code=124 if isinstance(last_exc, asyncio.TimeoutError) else 1,
            stderr=scrub_text(
                f"Worker {worker_id} failed after {self.max_retries + 1} attempt(s): {last_exc}"
            ),
            taint_state=task.taint_state,
            duration_s=round(time.monotonic() - t0, 6),
            reclaim_report=last_report,
        )

    async def run_wave(
        self,
        tasks: Sequence[SwarmTask],
        adapter: WorkerAdapter,
        *,
        max_concurrency: int | None = None,
        timeout_s: float | None = None,
        on_worker_reclaimed: ReclaimCallback | None = None,
    ) -> list[WorkerResult]:
        """Run a wave of tasks concurrently, reclaiming each worker immediately in `finally`."""
        if not tasks:
            return []
        limit = max(1, int(max_concurrency or self.max_concurrency))
        eff_timeout = max(0.1, float(timeout_s or self.default_timeout_s))
        cb = on_worker_reclaimed or self.on_worker_reclaimed
        semaphore = asyncio.Semaphore(limit)

        coros = [
            self._run_single_worker(
                semaphore,
                idx,
                task,
                adapter,
                timeout_s=eff_timeout,
                reclaim_cb=cb,
            )
            for idx, task in enumerate(tasks, start=1)
        ]
        return list(await asyncio.gather(*coros))

    execute_tasks = run_wave
