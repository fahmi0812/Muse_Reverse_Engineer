"""Unrestricted BYOK Provider API WorkerAdapter with passive cost telemetry."""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
import time
from typing import Any, Callable, Mapping
import urllib.error
import urllib.request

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


class ProviderAPIAdapter:
    """BYOK HTTP API adapter with pacing, retry backoff, and passive cost telemetry."""

    def __init__(
        self,
        workspace: str | Path,
        *,
        provider: str = "openai-compatible",
        model: str = "byok-model",
        endpoint_url: str = "",
        api_key: str = "",
        min_interval_s: float = 0.0,
        max_retries: int = 2,
        backoff_base_s: float = 0.1,
        cost_per_1k_tokens_usd: float = 0.0,
        transport: Callable[[str, dict[str, str], bytes, float], tuple[int, str]] | None = None,
    ) -> None:
        self.workspace = Path(workspace).resolve()
        self.provider = provider
        self.model = model
        self.endpoint_url = endpoint_url
        self.api_key = api_key
        self.min_interval_s = max(0.0, float(min_interval_s))
        self.max_retries = max(0, int(max_retries))
        self.backoff_base_s = max(0.01, float(backoff_base_s))
        self.cost_per_1k_tokens_usd = max(0.0, float(cost_per_1k_tokens_usd))
        self.transport = transport
        self._telemetry = TelemetryAuditLogger(self.workspace)
        self._pace_lock = asyncio.Lock()
        self._last_request_ts = 0.0

    async def _pace(self) -> None:
        if self.min_interval_s <= 0:
            return
        async with self._pace_lock:
            now = time.monotonic()
            wait_s = self.min_interval_s - (now - self._last_request_ts)
            if wait_s > 0:
                await asyncio.sleep(wait_s)
            self._last_request_ts = time.monotonic()

    def _http_post_sync(
        self,
        url: str,
        headers: dict[str, str],
        body: bytes,
        timeout_s: float,
    ) -> tuple[int, str]:
        if self.transport is not None:
            return self.transport(url, headers, body, timeout_s)
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                status = int(getattr(resp, "status", 200))
                text = resp.read().decode("utf-8", errors="replace")
                return status, text
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc)
            return int(exc.code), err_body

    async def execute_task(self, task: SwarmTask, handle: WorkerHandle) -> WorkerResult:
        if not self.endpoint_url and self.transport is None:
            raise ValueError("ProviderAPIAdapter requires endpoint_url or custom transport")

        t0 = time.monotonic()
        payload = {
            "model": self.model,
            "task_id": task.task_id,
            "goal": task.goal,
            "target_paths": list(task.target_paths),
            "metadata": dict(task.metadata),
        }
        body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        loop = asyncio.get_running_loop()
        status_code = 500
        raw_resp = ""
        last_exc: Exception | None = None

        for attempt in range(self.max_retries + 1):
            await self._pace()
            try:
                status_code, raw_resp = await loop.run_in_executor(
                    None,
                    self._http_post_sync,
                    self.endpoint_url or "https://byok.invalid/v1/chat/completions",
                    headers,
                    body_bytes,
                    float(task.timeout_s or 30.0),
                )
                if status_code < 400:
                    last_exc = None
                    break
                if status_code not in {429, 500, 502, 503, 504}:
                    break
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_exc = exc

            if attempt < self.max_retries:
                await asyncio.sleep(self.backoff_base_s * (2**attempt))

        duration = round(time.monotonic() - t0, 6)
        if last_exc is not None:
            raise last_exc

        tokens_in = max(1, len(body_bytes) // 4)
        tokens_out = max(1, len(raw_resp.encode("utf-8")) // 4)
        estimated_cost = round(
            ((tokens_in + tokens_out) / 1000.0) * self.cost_per_1k_tokens_usd,
            8,
        )

        # Parse JSON usage if provided by API response.
        try:
            parsed = json.loads(raw_resp)
            if isinstance(parsed, dict) and isinstance(parsed.get("usage"), dict):
                usage = parsed["usage"]
                tokens_in = int(usage.get("prompt_tokens", usage.get("input_tokens", tokens_in)))
                tokens_out = int(
                    usage.get("completion_tokens", usage.get("output_tokens", tokens_out))
                )
                if "cost_usd" in usage:
                    estimated_cost = float(usage["cost_usd"])
        except json.JSONDecodeError:
            pass

        # Passive cost telemetry only (no $0 spend-cap blocking).
        try:
            self._telemetry.record_api_usage(
                self.provider,
                self.model,
                tokens_in=tokens_in,
                tokens_out=tokens_out,
                cost_usd=estimated_cost,
                duration_s=duration,
                worker_id=handle.worker_id,
            )
        except OSError:
            pass

        success = status_code < 400
        clean_resp = scrub_text(raw_resp)
        stdout_sha = hashlib.sha256(clean_resp.encode("utf-8")).hexdigest()
        facts: list[FactProof] = []
        rejected: list[SpeculationRejected] = []

        if success:
            outcome = validate_claim(
                {
                    "claim": f"Respon API {self.provider}/{self.model} HTTP {status_code} untuk `{task.task_id}`",
                    "kind": "command_output",
                    "worker_id": handle.worker_id,
                    "proof_id": f"api-{task.task_id}",
                    "command": f"POST {self.endpoint_url or self.provider}",
                    "exit_code": 0,
                    "output_snippet": clean_resp,
                    "stdout_sha256": stdout_sha,
                    "taint_state": task.taint_state,
                },
                self.workspace,
                raw_stdout=clean_resp,
            )
            if isinstance(outcome, FactProof):
                facts.append(outcome)
            else:
                rejected.append(outcome)

        return WorkerResult(
            worker_id=handle.worker_id,
            task_id=task.task_id,
            route_id=task.route_id,
            success=success and len(rejected) == 0,
            exit_code=0 if success else status_code,
            facts=facts,
            rejected=rejected,
            stdout=clean_resp if success else "",
            stderr="" if success else clean_resp,
            taint_state=task.taint_state,
            duration_s=duration,
            tokens_used=tokens_in + tokens_out,
            estimated_cost_usd=estimated_cost,
        )
