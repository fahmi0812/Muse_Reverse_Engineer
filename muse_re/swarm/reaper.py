"""Immediate Resource Reaper for `muse-re` (tabs, procs, temp_dirs, worktrees, RAM)."""

from __future__ import annotations

import asyncio
import gc
import inspect
from pathlib import Path
import resource
import shutil
import time
from typing import Any

from muse_re.core.schemas import BrowserTabHandle, ReclaimReport, WorkerHandle


def read_process_rss_kb() -> int:
    """Read current resident set size (RSS) in kilobytes."""
    status_path = Path("/proc/self/status")
    if status_path.is_file():
        try:
            for line in status_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        return int(parts[1])
        except OSError:
            pass
    try:
        return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    except (OSError, ValueError):
        return 0


def _is_proc_alive(proc: Any) -> bool:
    if hasattr(proc, "poll") and callable(proc.poll):
        return proc.poll() is None
    if hasattr(proc, "returncode"):
        return proc.returncode is None
    return False


class ResourceReaper:
    """Reclaims browser tabs, subprocesses, temp dirs, worktrees, and RAM immediately."""

    def __init__(self, *, terminate_grace_s: float = 0.2, run_gc: bool = True) -> None:
        self.terminate_grace_s = max(0.01, float(terminate_grace_s))
        self.run_gc = bool(run_gc)

    def reclaim(self, handle: WorkerHandle) -> ReclaimReport:
        """Synchronously reclaim all tracked resources on `handle`."""
        t0 = time.monotonic()
        rss_before = read_process_rss_kb()
        errors: list[str] = []

        tabs_closed = 0
        for tab in list(handle.browser_tabs):
            if isinstance(tab, BrowserTabHandle):
                was_closed = tab.closed
                try:
                    tab.close()
                    if not was_closed:
                        tabs_closed += 1
                except Exception as exc:
                    tab.closed = True
                    errors.append(f"tab:{tab.tab_id}:{exc}")
            elif hasattr(tab, "close"):
                try:
                    tab.close()
                    tabs_closed += 1
                except Exception as exc:
                    errors.append(f"tab_obj:{exc}")

        procs_terminated = 0
        procs_killed = 0
        for proc in list(handle.subprocesses):
            try:
                if not _is_proc_alive(proc):
                    continue
                proc.terminate()
                procs_terminated += 1
                if isinstance(proc, asyncio.subprocess.Process) or inspect.iscoroutinefunction(
                    getattr(proc, "wait", None)
                ):
                    # Async process cannot be awaited in sync reclaim(); terminate signal sent.
                    continue
                try:
                    if hasattr(proc, "wait"):
                        proc.wait(timeout=self.terminate_grace_s)
                except Exception:
                    if _is_proc_alive(proc) and hasattr(proc, "kill"):
                        proc.kill()
                        procs_killed += 1
                        if hasattr(proc, "wait"):
                            try:
                                proc.wait(timeout=self.terminate_grace_s)
                            except Exception:
                                pass
            except Exception as exc:
                errors.append(f"proc:{exc}")

        handles_closed = 0
        for obj in list(handle.open_handles):
            try:
                if hasattr(obj, "close") and callable(obj.close):
                    obj.close()
                    handles_closed += 1
            except Exception as exc:
                errors.append(f"handle:{exc}")

        temp_dirs_removed = 0
        for dpath in list(handle.temp_dirs):
            p = Path(dpath)
            existed = p.exists()
            try:
                shutil.rmtree(p, ignore_errors=True)
                if existed and not p.exists():
                    temp_dirs_removed += 1
            except Exception as exc:
                errors.append(f"temp_dir:{dpath}:{exc}")

        worktrees_removed = 0
        for wpath in list(handle.worktrees):
            p = Path(wpath)
            existed = p.exists()
            try:
                shutil.rmtree(p, ignore_errors=True)
                if existed and not p.exists():
                    worktrees_removed += 1
            except Exception as exc:
                errors.append(f"worktree:{wpath}:{exc}")

        handle.browser_tabs.clear()
        handle.subprocesses.clear()
        handle.temp_dirs.clear()
        handle.worktrees.clear()
        handle.open_handles.clear()
        handle.payload_refs.clear()

        if self.run_gc:
            gc.collect()

        rss_after = read_process_rss_kb()
        duration_ms = round((time.monotonic() - t0) * 1000.0, 3)
        return ReclaimReport(
            worker_id=handle.worker_id,
            tabs_closed=tabs_closed,
            procs_terminated=procs_terminated,
            procs_killed=procs_killed,
            temp_dirs_removed=temp_dirs_removed,
            worktrees_removed=worktrees_removed,
            handles_closed=handles_closed,
            rss_before_kb=rss_before,
            rss_after_kb=rss_after,
            rss_delta_kb=rss_after - rss_before,
            reclaim_duration_ms=duration_ms,
            errors=errors,
        )

    async def reclaim_async(self, handle: WorkerHandle) -> ReclaimReport:
        """Asynchronously reclaim all tracked resources on `handle`."""
        t0 = time.monotonic()
        rss_before = read_process_rss_kb()
        errors: list[str] = []

        tabs_closed = 0
        for tab in list(handle.browser_tabs):
            if isinstance(tab, BrowserTabHandle):
                was_closed = tab.closed
                try:
                    if not was_closed and tab.close_callback is not None:
                        cb_res = tab.close_callback()
                        if inspect.isawaitable(cb_res):
                            await cb_res
                        tab.closed = True
                        tabs_closed += 1
                    else:
                        tab.close()
                        if not was_closed:
                            tabs_closed += 1
                except Exception as exc:
                    tab.closed = True
                    errors.append(f"tab:{tab.tab_id}:{exc}")
            elif hasattr(tab, "close"):
                try:
                    res = tab.close()
                    if inspect.isawaitable(res):
                        await res
                    tabs_closed += 1
                except Exception as exc:
                    errors.append(f"tab_obj:{exc}")

        procs_terminated = 0
        procs_killed = 0
        for proc in list(handle.subprocesses):
            try:
                if not _is_proc_alive(proc):
                    continue
                proc.terminate()
                procs_terminated += 1
                wait_fn = getattr(proc, "wait", None)
                is_async_wait = isinstance(
                    proc, asyncio.subprocess.Process
                ) or inspect.iscoroutinefunction(wait_fn)
                try:
                    if callable(wait_fn):
                        if is_async_wait:
                            await asyncio.wait_for(wait_fn(), timeout=self.terminate_grace_s)
                        else:
                            await asyncio.to_thread(wait_fn, timeout=self.terminate_grace_s)
                except (asyncio.TimeoutError, Exception):
                    if _is_proc_alive(proc) and hasattr(proc, "kill"):
                        proc.kill()
                        procs_killed += 1
                        if callable(wait_fn):
                            try:
                                if is_async_wait:
                                    await asyncio.wait_for(
                                        wait_fn(), timeout=self.terminate_grace_s
                                    )
                                else:
                                    await asyncio.to_thread(
                                        wait_fn, timeout=self.terminate_grace_s
                                    )
                            except Exception:
                                pass
            except Exception as exc:
                errors.append(f"proc:{exc}")

        handles_closed = 0
        for obj in list(handle.open_handles):
            try:
                if hasattr(obj, "close") and callable(obj.close):
                    res = obj.close()
                    if inspect.isawaitable(res):
                        await res
                    handles_closed += 1
            except Exception as exc:
                errors.append(f"handle:{exc}")

        temp_dirs_removed = 0
        for dpath in list(handle.temp_dirs):
            p = Path(dpath)
            existed = p.exists()
            try:
                shutil.rmtree(p, ignore_errors=True)
                if existed and not p.exists():
                    temp_dirs_removed += 1
            except Exception as exc:
                errors.append(f"temp_dir:{dpath}:{exc}")

        worktrees_removed = 0
        for wpath in list(handle.worktrees):
            p = Path(wpath)
            existed = p.exists()
            try:
                shutil.rmtree(p, ignore_errors=True)
                if existed and not p.exists():
                    worktrees_removed += 1
            except Exception as exc:
                errors.append(f"worktree:{wpath}:{exc}")

        handle.browser_tabs.clear()
        handle.subprocesses.clear()
        handle.temp_dirs.clear()
        handle.worktrees.clear()
        handle.open_handles.clear()
        handle.payload_refs.clear()

        if self.run_gc:
            gc.collect()

        rss_after = read_process_rss_kb()
        duration_ms = round((time.monotonic() - t0) * 1000.0, 3)
        return ReclaimReport(
            worker_id=handle.worker_id,
            tabs_closed=tabs_closed,
            procs_terminated=procs_terminated,
            procs_killed=procs_killed,
            temp_dirs_removed=temp_dirs_removed,
            worktrees_removed=worktrees_removed,
            handles_closed=handles_closed,
            rss_before_kb=rss_before,
            rss_after_kb=rss_after,
            rss_delta_kb=rss_after - rss_before,
            reclaim_duration_ms=duration_ms,
            errors=errors,
        )
