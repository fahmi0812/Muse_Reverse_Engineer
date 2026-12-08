"""Antigravity Workflow & Browser-Tab Bridge Adapter for `muse-re`."""

from __future__ import annotations

import hashlib
import inspect
from pathlib import Path
import time
from typing import Any, Callable, Mapping

from muse_re.core.schemas import (
    BrowserTabHandle,
    FactProof,
    SpeculationRejected,
    SwarmTask,
    WorkerHandle,
    WorkerResult,
)
from muse_re.engine.fact_gate import validate_claim
from muse_re.security.scrubber import scrub_obj, scrub_text


class AntigravityWorkflowAdapter:
    """Bridges Antigravity subagent workflows & tracks browser tab lifecycles."""

    def __init__(
        self,
        workspace: str | Path,
        *,
        workflow_name: str = "muse-re-subagent",
        dispatcher: Callable[[dict[str, Any]], Any] | None = None,
        tab_closer: Callable[[str], Any] | None = None,
    ) -> None:
        self.workspace = Path(workspace).resolve()
        self.workflow_name = workflow_name
        self.dispatcher = dispatcher
        self.tab_closer = tab_closer

    def build_dispatch_payload(self, task: SwarmTask, handle: WorkerHandle) -> dict[str, Any]:
        """Build explicit Antigravity subagent dispatch metadata without raw CoT."""
        return scrub_obj(
            {
                "workflow": self.workflow_name,
                "worker_id": handle.worker_id,
                "task_id": task.task_id,
                "shard_index": task.shard_index,
                "goal": task.goal,
                "route_id": task.route_id,
                "target_paths": list(task.target_paths),
                "taint_state": task.taint_state,
                "timeout_s": task.timeout_s,
                "metadata": dict(task.metadata),
            }
        )

    async def execute_task(self, task: SwarmTask, handle: WorkerHandle) -> WorkerResult:
        t0 = time.monotonic()
        tab_id = f"ag-tab-{handle.worker_id}-{task.shard_index}"
        target_url = str(task.metadata.get("browser_url") or "")
        if target_url or task.metadata.get("track_browser_tab"):
            closer = (lambda tid=tab_id: self.tab_closer(tid)) if self.tab_closer else None
            handle.browser_tabs.append(
                BrowserTabHandle(
                    tab_id=tab_id,
                    url=target_url or "about:blank",
                    context_id=f"ag-ctx-{handle.worker_id}",
                    closed=False,
                    close_callback=closer,
                )
            )

        payload = self.build_dispatch_payload(task, handle)
        response: Mapping[str, Any] = {}
        if self.dispatcher is not None:
            raw_res = self.dispatcher(payload)
            if inspect.isawaitable(raw_res):
                raw_res = await raw_res
            if isinstance(raw_res, Mapping):
                response = raw_res

        duration = round(time.monotonic() - t0, 6)
        raw_stdout = str(response.get("stdout") or f"antigravity_dispatch:{task.task_id}")
        clean_stdout = scrub_text(raw_stdout)
        stdout_sha = hashlib.sha256(clean_stdout.encode("utf-8")).hexdigest()

        facts: list[FactProof] = []
        rejected: list[SpeculationRejected] = []

        raw_claims = response.get("claims")
        if isinstance(raw_claims, list):
            for item in raw_claims:
                if isinstance(item, Mapping):
                    out = validate_claim(item, self.workspace, raw_stdout=clean_stdout)
                    if isinstance(out, FactProof):
                        facts.append(out)
                    else:
                        rejected.append(out)
        else:
            out = validate_claim(
                {
                    "claim": f"Workflow Antigravity `{self.workflow_name}` mengeksekusi tugas `{task.task_id}`",
                    "kind": "command_output",
                    "worker_id": handle.worker_id,
                    "proof_id": f"ag-{task.task_id}",
                    "command": f"antigravity:{self.workflow_name}",
                    "output_snippet": clean_stdout,
                    "stdout_sha256": stdout_sha,
                    "taint_state": task.taint_state,
                },
                self.workspace,
                raw_stdout=clean_stdout,
            )
            if isinstance(out, FactProof):
                facts.append(out)
            else:
                rejected.append(out)

        success = bool(response.get("success", True)) and len(rejected) == 0
        exit_code = int(response.get("exit_code", 0 if success else 1))
        return WorkerResult(
            worker_id=handle.worker_id,
            task_id=task.task_id,
            route_id=task.route_id,
            success=success,
            exit_code=exit_code,
            facts=facts,
            rejected=rejected,
            stdout=clean_stdout,
            stderr=scrub_text(str(response.get("stderr") or "")),
            taint_state=task.taint_state,
            duration_s=duration,
        )
