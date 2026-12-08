#!/usr/bin/env python3
"""Elastic Swarm Benchmark for `muse-re` (default 60 or 100 workers)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import tempfile
import time
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from muse_re.core.schemas import SwarmTask  # noqa: E402
from muse_re.security.taint_guard import TAINT_CLEAN  # noqa: E402
from muse_re.swarm.adapters import (  # noqa: E402
    DeterministicMockAdapter,
    LocalAsyncSubprocessAdapter,
)
from muse_re.swarm.reaper import read_process_rss_kb  # noqa: E402
from muse_re.swarm.supervisor import SwarmSupervisor  # noqa: E402


def run_benchmark(workers: int = 60, adapter_name: str = "mock") -> dict[str, Any]:
    """Run an elastic swarm benchmark and measure wall time, memory, and resource cleanup."""
    if workers < 1 or workers > 100:
        raise ValueError(f"workers must be in 1..100, got {workers}")

    with tempfile.TemporaryDirectory(prefix="muse_bench_") as tmp_dir:
        ws = Path(tmp_dir)
        sample_file = ws / "sample.py"
        sample_file.write_text(
            "def add(a: int, b: int) -> int:\n    return a + b\n",
            encoding="utf-8",
        )

        rss_before = read_process_rss_kb()
        t0 = time.monotonic()

        supervisor = SwarmSupervisor(ws, persist_memory=False)
        if adapter_name == "mock":
            adapter: Any = DeterministicMockAdapter(
                workspace=ws,
                latency_s=0.002,
                open_tabs_per_worker=1,
            )
            tasks = None
        elif adapter_name == "local":
            adapter = LocalAsyncSubprocessAdapter(ws)
            tasks = [
                SwarmTask(
                    task_id=f"bench-{i + 1:03d}",
                    goal=f"Benchmark {workers} local workers",
                    shard_index=i,
                    target_paths=["sample.py"],
                    command=[sys.executable, "-c", f"print('bench-{i}')"],
                    taint_state=TAINT_CLEAN,
                )
                for i in range(workers)
            ]
        else:
            raise ValueError(f"Unsupported benchmark adapter: {adapter_name!r}")

        res = supervisor.run(
            f"Benchmark {workers} workers ({adapter_name})",
            adapter,
            tasks=tasks,
            target_paths=["sample.py"],
            requested_workers=workers,
            repo_metrics={"file_count": 10, "dep_depth": 2, "domain_count": 2, "risk_weight": 5},
        )

        wall_time_s = round(time.monotonic() - t0, 4)
        rss_after = read_process_rss_kb()
        rss_delta_kb = rss_after - rss_before

        workers_done = len(res.worker_results)
        throughput = round(workers_done / max(0.0001, wall_time_s), 2)
        browser_tabs_closed = sum(r.tabs_closed for r in res.reclaim_reports)
        if adapter_name == "mock":
            temp_dirs_remaining = sum(
                1 for d in adapter.created_temp_dirs if Path(d).exists()
            )
        else:
            temp_dirs_remaining = 0

        digest_bytes = res.ledger.digest_bytes if res.ledger else 0

        return {
            "adapter": adapter_name,
            "requested_workers": workers,
            "workers_done": workers_done,
            "waves_executed": res.waves_executed,
            "wall_time_s": wall_time_s,
            "throughput": throughput,
            "browser_tabs_closed": browser_tabs_closed,
            "temp_dirs_remaining": temp_dirs_remaining,
            "digest_bytes": digest_bytes,
            "rss_delta_kb": rss_delta_kb,
        }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Benchmark muse-re elastic swarm.")
    ap.add_argument("--workers", type=int, default=60, help="Number of workers (1..100)")
    ap.add_argument("--adapter", choices=["mock", "local"], default="mock")
    ap.add_argument("--json", action="store_true", help="Print JSON only")
    args = ap.parse_args(argv)

    metrics = run_benchmark(workers=args.workers, adapter_name=args.adapter)
    print(json.dumps(metrics, indent=2, ensure_ascii=False))

    ok = (
        metrics["workers_done"] == args.workers
        and metrics["temp_dirs_remaining"] == 0
        and metrics["digest_bytes"] <= 8192
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
