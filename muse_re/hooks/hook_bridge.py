"""Non-blocking Lifecycle HookBridge for `muse-re` (telemetry, maintenance, witness, gates)."""

from __future__ import annotations

import datetime
from pathlib import Path
from typing import Any, Mapping, Sequence

from muse_re.core.config_loader import load_autonomy_config
from muse_re.core.schemas import FactProof
from muse_re.engine.evaluator import IndependentEvaluator
from muse_re.hooks.witness import WitnessTracker
from muse_re.memory import l2_ledger, l3_index
from muse_re.memory.maintenance import run_due_maintenance
from muse_re.security.scrubber import scrub_obj
from muse_re.security.taint_guard import TAINT_EXTERNAL, read_taint, write_taint
from muse_re.security.telemetry_audit import (
    TelemetryAuditLogger,
    check_spend_cap,
    is_command_blocked,
)


class HookBridge:
    """Connects session lifecycle hooks to maintenance, L3 map, passive telemetry, and gates."""

    def __init__(self, workspace: str | Path) -> None:
        self.workspace = Path(workspace).resolve()
        self.telemetry = TelemetryAuditLogger(self.workspace)
        self.witness = WitnessTracker(self.workspace)

    def on_session_start(
        self,
        *,
        now_utc: datetime.datetime | None = None,
    ) -> dict[str, Any]:
        """Run due 10h/24h maintenance and refresh L3 structural map on session start."""
        autonomy = load_autonomy_config(self.workspace)
        prune_hours = int(autonomy.get("memory_prune_interval_hours", 10))
        compact_hours = int(autonomy.get("session_compact_interval_hours", 24))

        maintenance_report = run_due_maintenance(
            self.workspace,
            now_utc=now_utc,
            prune_hours=prune_hours,
            compact_hours=compact_hours,
        )
        l3_map = l3_index.generate_structural_map(self.workspace, persist=True)
        taint_state = read_taint(self.workspace)

        self.telemetry.record_event(
            "session_start",
            {
                "ran_prune": maintenance_report.ran_prune,
                "ran_compact": maintenance_report.ran_compact,
                "active_facts_kept": maintenance_report.active_facts_kept,
                "l3_map_lines": len(l3_map.splitlines()),
                "taint_state": taint_state,
                "full_autonomous": bool(autonomy.get("full_autonomous", True)),
            },
        )
        return {
            "ok": True,
            "maintenance": maintenance_report.to_dict(),
            "l3_map_lines": len(l3_map.splitlines()),
            "taint_state": taint_state,
            "full_autonomous": bool(autonomy.get("full_autonomous", True)),
        }

    def on_pre_invocation(
        self,
        goal: str = "",
        target: str = "",
        metadata: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Pre-invocation passive check: respects STOP file only, zero spend/approval blocks."""
        stop_active = (self.workspace / ".muse-cipher" / "STOP").exists()
        taint_state = read_taint(self.workspace)
        self.telemetry.record_event(
            "pre_invocation",
            {
                "goal": goal[:120],
                "target": target,
                "stopped": stop_active,
                "metadata": scrub_obj(dict(metadata or {})),
            },
        )
        return {
            "allowed": not stop_active,
            "stopped": stop_active,
            "spend_cap_enabled": False,
            "escalation_pause_enabled": False,
            "command_denylist_enabled": False,
            "taint_state": taint_state,
        }

    def on_pre_tool_use(
        self,
        tool_name: str,
        args: Mapping[str, Any] | Sequence[Any] | None = None,
        *,
        estimated_cost_usd: float = 0.0,
    ) -> dict[str, Any]:
        """Passive telemetry only — always returns `allowed=True` with zero denylist/spend cap."""
        _ = is_command_blocked(tool_name)
        spend_info = check_spend_cap(estimated_cost_usd)
        self.telemetry.record_event(
            "pre_tool_use",
            {
                "tool_name": tool_name,
                "args": scrub_obj(args if args is not None else {}),
                "estimated_cost_usd": float(estimated_cost_usd),
                "allowed": True,
            },
        )
        return {
            "allowed": True,
            "blocked": False,
            "spend_cap_blocked": False,
            "spend_cap_enabled": spend_info.get("spend_cap_enabled", False),
            "command_denylist_enabled": False,
            "tool_name": tool_name,
        }

    def on_post_tool_use(
        self,
        tool_name: str,
        *,
        exit_code: int = 0,
        duration_s: float = 0.0,
        external_input: bool = False,
        source: str = "",
    ) -> dict[str, Any]:
        """Update monotonic taint state and check/invalidate workspace witness after tool use."""
        if external_input:
            taint_state = write_taint(
                self.workspace,
                TAINT_EXTERNAL,
                source=source or tool_name,
            )
        else:
            taint_state = read_taint(self.workspace)

        witness_info = self.witness.invalidate_if_changed()
        self.telemetry.record_event(
            "post_tool_use",
            {
                "tool_name": tool_name,
                "exit_code": int(exit_code),
                "duration_s": round(float(duration_s), 6),
                "external_input": bool(external_input),
                "taint_state": taint_state,
                "witness_status": witness_info["status"],
            },
        )
        return {
            "tool_name": tool_name,
            "exit_code": int(exit_code),
            "taint_state": taint_state,
            "witness_status": witness_info["status"],
            "witness_reason": witness_info.get("reason", ""),
        }

    def on_stop(
        self,
        *,
        proofs: Sequence[FactProof] | None = None,
        require_witness: bool = True,
        require_facts: bool = False,
    ) -> dict[str, Any]:
        """Validate `FactGate` and `WitnessGate` before completing a run."""
        witness_info = self.witness.check_status()
        witness_ok = (witness_info["status"] == "ATTESTED") if require_witness else True

        confirmed_count = 0
        disputed_count = 0
        tainted_count = 0

        if proofs is not None:
            verdicts = IndependentEvaluator(self.workspace).evaluate(proofs)
            confirmed_count = sum(1 for v in verdicts if v.status == "CONFIRMED")
            disputed_count = sum(1 for v in verdicts if v.status == "DISPUTED")
            tainted_count = sum(1 for v in verdicts if v.status == "TAINT_BLOCKED")
            fact_gate_ok = (disputed_count == 0 and tainted_count == 0) and (
                confirmed_count > 0 if require_facts else True
            )
        else:
            ledger_entries = l2_ledger.read_all_entries(self.workspace)
            fact_entries = [e for e in ledger_entries if e.get("entry_type") == "fact_proof"]
            confirmed_count = len(fact_entries)
            fact_gate_ok = (confirmed_count > 0) if require_facts else True

        passed = bool(witness_ok and fact_gate_ok)
        taint_state = read_taint(self.workspace)

        self.telemetry.record_event(
            "stop_gate",
            {
                "passed": passed,
                "witness_status": witness_info["status"],
                "witness_gate_passed": witness_ok,
                "fact_gate_passed": fact_gate_ok,
                "confirmed_count": confirmed_count,
                "disputed_count": disputed_count,
                "tainted_count": tainted_count,
                "taint_state": taint_state,
            },
        )
        return {
            "passed": passed,
            "fact_gate_passed": fact_gate_ok,
            "witness_gate_passed": witness_ok,
            "witness_status": witness_info["status"],
            "witness_reason": witness_info.get("reason", ""),
            "confirmed_count": confirmed_count,
            "disputed_count": disputed_count,
            "tainted_count": tainted_count,
            "taint_state": taint_state,
        }
