"""Local asynchronous subprocess WorkerAdapter for `muse-re`."""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
import tempfile
import time

from muse_re.core.schemas import (
    FactProof,
    SpeculationRejected,
    SwarmTask,
    WorkerHandle,
    WorkerResult,
)
from muse_re.engine.fact_gate import validate_claim
from muse_re.security.scrubber import scrub_text
from muse_re.security.telemetry_audit import TelemetryAuditLogger


class LocalAsyncSubprocessAdapter:
    """Executes local CLI commands asynchronously with FactGate + passive telemetry."""

    def __init__(
        self,
        workspace: str | Path,
        *,
        default_timeout_s: float = 30.0,
        record_telemetry: bool = True,
    ) -> None:
        self.workspace = Path(workspace).resolve()
        self.default_timeout_s = max(0.5, float(default_timeout_s))
        self.record_telemetry = record_telemetry
        self._telemetry = TelemetryAuditLogger(self.workspace)

    async def execute_task(self, task: SwarmTask, handle: WorkerHandle) -> WorkerResult:
        t0 = time.monotonic()
        argv = [str(x) for x in task.command]
        if not argv:
            return WorkerResult(
                worker_id=handle.worker_id,
                task_id=task.task_id,
                route_id=task.route_id,
                success=False,
                exit_code=2,
                stderr="Empty command in SwarmTask",
                taint_state=task.taint_state,
                duration_s=0.0,
            )

        scratch_dir = tempfile.mkdtemp(prefix=f"muse_local_{handle.worker_id}_")
        handle.temp_dirs.append(scratch_dir)

        proc = await asyncio.create_subprocess_exec(
            *argv,
            cwd=str(self.workspace),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        handle.subprocesses.append(proc)

        timeout = float(task.timeout_s or self.default_timeout_s)
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            try:
                proc.terminate()
            except ProcessLookupError:
                pass
            raise

        duration = round(time.monotonic() - t0, 6)
        raw_stdout = stdout_b.decode("utf-8", errors="replace")
        raw_stderr = stderr_b.decode("utf-8", errors="replace")
        clean_stdout = scrub_text(raw_stdout)
        clean_stderr = scrub_text(raw_stderr)
        exit_code = int(proc.returncode if proc.returncode is not None else 1)
        stdout_sha = hashlib.sha256(clean_stdout.encode("utf-8")).hexdigest()
        cmd_str = " ".join(argv)

        if self.record_telemetry:
            try:
                self._telemetry.record_command(
                    argv,
                    exit_code=exit_code,
                    duration_s=duration,
                    worker_id=handle.worker_id,
                    route_id=task.route_id,
                )
            except OSError:
                pass

        facts: list[FactProof] = []
        rejected: list[SpeculationRejected] = []
        outcome = validate_claim(
            {
                "claim": f"Perintah `{cmd_str}` selesai dengan exit_code={exit_code}",
                "kind": "command_output",
                "worker_id": handle.worker_id,
                "proof_id": f"cmd-{task.task_id}",
                "command": cmd_str,
                "exit_code": exit_code,
                "output_snippet": clean_stdout,
                "stdout_sha256": stdout_sha,
                "taint_state": task.taint_state,
            },
            self.workspace,
            raw_stdout=clean_stdout,
        )
        if isinstance(outcome, FactProof):
            facts.append(outcome)
        else:
            rejected.append(outcome)

        return WorkerResult(
            worker_id=handle.worker_id,
            task_id=task.task_id,
            route_id=task.route_id,
            success=(exit_code == 0),
            exit_code=exit_code,
            facts=facts,
            rejected=rejected,
            stdout=clean_stdout,
            stderr=clean_stderr,
            taint_state=task.taint_state,
            duration_s=duration,
        )
