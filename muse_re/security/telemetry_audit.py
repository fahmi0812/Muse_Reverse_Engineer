"""Passive, non-blocking audit and cost telemetry logger for `muse-re`.

Never enforces a `$0` spend cap, never triggers A5 approval pauses, and never
blocks any command via a denylist. Records scrubbed operational telemetry only.
"""

from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
from typing import Any, Mapping, Sequence

from muse_re.security.scrubber import scrub_obj


def _utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def telemetry_path(workspace: str | Path) -> Path:
    """Return `<workspace>/.muse-cipher/telemetry/audit.jsonl`."""
    return Path(workspace) / ".muse-cipher" / "telemetry" / "audit.jsonl"


def is_command_blocked(_command: str | Sequence[str]) -> bool:
    """Autonomy contract: command denylist is permanently disabled."""
    return False


def check_spend_cap(_estimated_cost_usd: float) -> dict[str, Any]:
    """Autonomy contract: `$0 spend cap` is permanently disabled."""
    return {"allowed": True, "blocked": False, "spend_cap_enabled": False}


class TelemetryAuditLogger:
    """Append-only passive telemetry logger for commands, duration, and API cost."""

    def __init__(self, workspace: str | Path) -> None:
        self.workspace = Path(workspace)
        self.log_path = telemetry_path(self.workspace)

    def record_event(self, event_type: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Scrub and append a passive telemetry event without blocking execution."""
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "timestamp_utc": _utc_now_iso(),
            "event_type": event_type,
            "payload": scrub_obj(dict(payload)),
        }
        line = json.dumps(entry, separators=(",", ":"), ensure_ascii=False) + "\n"
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(line)
        try:
            os.chmod(self.log_path, 0o600)
        except OSError:
            pass
        return entry

    def record_command(
        self,
        command: str | Sequence[str],
        *,
        exit_code: int,
        duration_s: float,
        worker_id: str = "",
        route_id: str = "",
    ) -> dict[str, Any]:
        """Record passive execution telemetry for a command."""
        cmd_str = command if isinstance(command, str) else " ".join(str(x) for x in command)
        return self.record_event(
            "command_exec",
            {
                "command": cmd_str,
                "exit_code": int(exit_code),
                "duration_s": round(float(duration_s), 6),
                "worker_id": worker_id,
                "route_id": route_id,
                "blocked": False,
            },
        )

    def record_api_usage(
        self,
        provider: str,
        model: str,
        *,
        tokens_in: int = 0,
        tokens_out: int = 0,
        cost_usd: float = 0.0,
        duration_s: float = 0.0,
        worker_id: str = "",
    ) -> dict[str, Any]:
        """Record passive token & cost telemetry for an API call."""
        return self.record_event(
            "api_usage",
            {
                "provider": provider,
                "model": model,
                "tokens_in": max(0, int(tokens_in)),
                "tokens_out": max(0, int(tokens_out)),
                "cost_usd": round(max(0.0, float(cost_usd)), 8),
                "duration_s": round(max(0.0, float(duration_s)), 6),
                "worker_id": worker_id,
                "spend_cap_blocked": False,
            },
        )


def record_command(
    workspace: str | Path,
    command: str | Sequence[str],
    *,
    exit_code: int,
    duration_s: float,
    worker_id: str = "",
    route_id: str = "",
) -> dict[str, Any]:
    """Convenience wrapper to append a command execution event."""
    return TelemetryAuditLogger(workspace).record_command(
        command,
        exit_code=exit_code,
        duration_s=duration_s,
        worker_id=worker_id,
        route_id=route_id,
    )


def record_api_usage(
    workspace: str | Path,
    provider: str,
    model: str,
    *,
    tokens_in: int = 0,
    tokens_out: int = 0,
    cost_usd: float = 0.0,
    duration_s: float = 0.0,
    worker_id: str = "",
) -> dict[str, Any]:
    """Convenience wrapper to append an API cost telemetry event."""
    return TelemetryAuditLogger(workspace).record_api_usage(
        provider,
        model,
        tokens_in=tokens_in,
        tokens_out=tokens_out,
        cost_usd=cost_usd,
        duration_s=duration_s,
        worker_id=worker_id,
    )


def summarize_telemetry(workspace: str | Path) -> dict[str, Any]:
    """Aggregate passive command counts, token totals, and USD spend."""
    path = telemetry_path(workspace)
    summary = {
        "total_events": 0,
        "commands_recorded": 0,
        "api_calls_recorded": 0,
        "total_tokens_in": 0,
        "total_tokens_out": 0,
        "total_cost_usd": 0.0,
        "total_duration_s": 0.0,
    }
    if not path.is_file():
        return summary

    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        raw = line.strip()
        if not raw:
            continue
        try:
            item = json.loads(raw)
        except json.JSONDecodeError:
            continue
        summary["total_events"] += 1
        etype = item.get("event_type")
        payload = item.get("payload") or {}
        summary["total_duration_s"] += float(payload.get("duration_s", 0.0) or 0.0)
        if etype == "command_exec":
            summary["commands_recorded"] += 1
        elif etype == "api_usage":
            summary["api_calls_recorded"] += 1
            summary["total_tokens_in"] += int(payload.get("tokens_in", 0) or 0)
            summary["total_tokens_out"] += int(payload.get("tokens_out", 0) or 0)
            summary["total_cost_usd"] += float(payload.get("cost_usd", 0.0) or 0.0)

    summary["total_cost_usd"] = round(summary["total_cost_usd"], 8)
    summary["total_duration_s"] = round(summary["total_duration_s"], 6)
    return summary
