"""Tests for Immediate Resource Reaper (`muse_re.swarm.reaper` & `AsyncSwarmPool`)."""

from __future__ import annotations

import asyncio
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from muse_re.core.schemas import BrowserTabHandle, ReclaimReport, SwarmTask, WorkerHandle, WorkerResult
from muse_re.swarm.pool import AsyncSwarmPool
from muse_re.swarm.reaper import ResourceReaper


class _ImmediateTimingAdapter:
    """Fast worker (shard 0) finishes immediately while slow worker (shard 1) waits."""

    def __init__(self, slow_gate: asyncio.Event) -> None:
        self.slow_gate = slow_gate
        self.tabs_by_shard: dict[int, BrowserTabHandle] = {}
        self.dirs_by_shard: dict[int, Path] = {}
        self.finish_times: dict[int, float] = {}

    async def execute_task(self, task: SwarmTask, handle: WorkerHandle) -> WorkerResult:
        tab = BrowserTabHandle(tab_id=f"tab-{task.shard_index}", url="mock://test")
        handle.browser_tabs.append(tab)
        self.tabs_by_shard[task.shard_index] = tab

        tdir = Path(tempfile.mkdtemp(prefix=f"muse_reaper_test_{task.shard_index}_"))
        (tdir / "scratch.txt").write_text("temp", encoding="utf-8")
        handle.temp_dirs.append(str(tdir))
        self.dirs_by_shard[task.shard_index] = tdir

        if task.shard_index == 0:
            await asyncio.sleep(0.01)
            self.finish_times[0] = time.monotonic()
        else:
            await self.slow_gate.wait()
            self.finish_times[1] = time.monotonic()

        return WorkerResult(
            worker_id=handle.worker_id,
            task_id=task.task_id,
            success=True,
            exit_code=0,
        )


class TestResourceReaper(unittest.TestCase):
    def test_sync_reclaim_closes_tabs_handles_and_deletes_temp_dirs(self) -> None:
        reaper = ResourceReaper()
        closed_callbacks = []
        tab = BrowserTabHandle(
            tab_id="t1",
            url="https://example.invalid",
            close_callback=lambda: closed_callbacks.append("t1"),
        )
        tdir = Path(tempfile.mkdtemp(prefix="muse_reap_sync_"))
        wdir = Path(tempfile.mkdtemp(prefix="muse_worktree_sync_"))

        class _Closable:
            def __init__(self) -> None:
                self.is_closed = False

            def close(self) -> None:
                self.is_closed = True

        h_obj = _Closable()
        handle = WorkerHandle(
            worker_id="w-sync",
            task_id="t-sync",
            browser_tabs=[tab],
            temp_dirs=[str(tdir)],
            worktrees=[str(wdir)],
            open_handles=[h_obj],
        )
        report = reaper.reclaim(handle)
        self.assertEqual(report.tabs_closed, 1)
        self.assertEqual(report.temp_dirs_removed, 1)
        self.assertEqual(report.worktrees_removed, 1)
        self.assertEqual(report.handles_closed, 1)
        self.assertTrue(tab.closed)
        self.assertEqual(closed_callbacks, ["t1"])
        self.assertFalse(tdir.exists())
        self.assertFalse(wdir.exists())
        self.assertTrue(h_obj.is_closed)

    def test_immediate_reclaim_occurs_before_slow_worker_finishes(self) -> None:
        async def _run() -> None:
            slow_gate = asyncio.Event()
            adapter = _ImmediateTimingAdapter(slow_gate)
            reclaim_timestamps: dict[str, float] = {}
            fast_reclaimed = asyncio.Event()

            def _on_reclaimed(worker_id: str, report: ReclaimReport) -> None:
                reclaim_timestamps[worker_id] = time.monotonic()
                if "fast" in worker_id:
                    fast_reclaimed.set()

            pool = AsyncSwarmPool(max_concurrency=4, max_retries=0, on_worker_reclaimed=_on_reclaimed)
            tasks = [
                SwarmTask(task_id="fast", goal="fast", shard_index=0),
                SwarmTask(task_id="slow", goal="slow", shard_index=1),
            ]

            wave_task = asyncio.create_task(pool.run_wave(tasks, adapter))

            # Wait until fast worker is reclaimed while slow worker is STILL blocked on slow_gate!
            await asyncio.wait_for(fast_reclaimed.wait(), timeout=2.0)

            fast_tab = adapter.tabs_by_shard[0]
            fast_dir = adapter.dirs_by_shard[0]
            self.assertTrue(fast_tab.closed, "Fast worker tab must close before slow worker completes")
            self.assertFalse(fast_dir.exists(), "Fast worker temp dir must be deleted before slow worker completes")
            self.assertNotIn(1, adapter.finish_times, "Slow worker must still be running during fast worker reclaim")

            # Release slow worker and await completion
            slow_gate.set()
            results = await wave_task
            self.assertEqual(len(results), 2)
            self.assertTrue(adapter.tabs_by_shard[1].closed)
            self.assertFalse(adapter.dirs_by_shard[1].exists())

            fast_reclaim_ts = next(ts for wid, ts in reclaim_timestamps.items() if "fast" in wid)
            self.assertLess(fast_reclaim_ts, adapter.finish_times[1])

        asyncio.run(_run())

    def test_reclaim_async_handles_popen_and_asyncio_process_cleanly(self) -> None:
        async def _run() -> None:
            reaper = ResourceReaper(terminate_grace_s=0.05, run_gc=False)
            # 1. subprocess.Popen ignoring SIGTERM until SIGKILL
            popen_proc = subprocess.Popen(
                [sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, lambda *_: None); time.sleep(10)"]
            )
            # 2. asyncio.subprocess.Process
            async_proc = await asyncio.create_subprocess_exec(
                sys.executable, "-c", "import time; time.sleep(10)"
            )
            await asyncio.sleep(0.05)  # allow signal handler setup
            handle = WorkerHandle(
                worker_id="w-procs",
                task_id="t-procs",
                subprocesses=[popen_proc, async_proc],
            )
            report = await reaper.reclaim_async(handle)
            self.assertEqual(report.errors, [])
            self.assertEqual(report.procs_terminated, 2)
            self.assertIsNotNone(popen_proc.poll())
            self.assertIsNotNone(async_proc.returncode)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
