"""Workspace hash-based WitnessTracker (`ATTESTED` / `STALE` / `FAILED`) for `muse-re`."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from muse_re.core.schemas import utc_now_iso
from muse_re.memory import l1_state, l3_index
from muse_re.security.repro_gate import ReproResult, canonical_cmd_sha256

WITNESS_FILENAME = "witness.json"
VALID_WITNESS_STATUSES: frozenset[str] = frozenset({"ATTESTED", "STALE", "FAILED"})


def _hash_baseline(baseline: Mapping[str, str]) -> str:
    """Compute a deterministic SHA-256 over sorted workspace `(rel_path, file_sha256)` pairs."""
    canonical = json.dumps(
        sorted((str(k), str(v)) for k, v in baseline.items()),
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class WitnessTracker:
    """Tracks workspace file hashes and ReproGate verification status (`ATTESTED`/`STALE`/`FAILED`)."""

    def __init__(self, workspace: str | Path) -> None:
        self.workspace = Path(workspace).resolve()

    def compute_workspace_hashes(self) -> dict[str, str]:
        """Return SHA-256 hashes of all tracked workspace files."""
        return l3_index.compute_diff_baseline(self.workspace)

    def read_record(self) -> dict[str, Any] | None:
        """Read the persisted witness record from L1 state, if present."""
        return l1_state.read_state_json(self.workspace, WITNESS_FILENAME, default=None)

    def record_verification(
        self,
        verify_cmd: Sequence[str] | str,
        passed: bool,
        *,
        repro_result: ReproResult | None = None,
        solution_id: str = "",
        reason: str = "",
    ) -> dict[str, Any]:
        """Record a verification outcome tied to the current workspace file hashes."""
        baseline = self.compute_workspace_hashes()
        baseline_sha = _hash_baseline(baseline)

        if isinstance(verify_cmd, str):
            cmd_list = verify_cmd.split() if verify_cmd.strip() else []
        else:
            cmd_list = [str(x) for x in verify_cmd]

        cmd_sha = (
            repro_result.verify_cmd_sha256
            if repro_result is not None and repro_result.verify_cmd_sha256
            else (canonical_cmd_sha256(cmd_list) if cmd_list else "")
        )
        exit_code = (
            repro_result.exit_code
            if repro_result is not None
            else (0 if passed else 1)
        )
        status = "ATTESTED" if passed else "FAILED"

        record: dict[str, Any] = {
            "status": status,
            "reason": reason or ("verification_passed" if passed else "verification_failed"),
            "baseline_sha256": baseline_sha,
            "file_count": len(baseline),
            "verify_cmd_sha256": cmd_sha,
            "exit_code": exit_code,
            "solution_id": solution_id,
            "recorded_at_utc": utc_now_iso(),
        }
        l1_state.write_state_json(self.workspace, WITNESS_FILENAME, record)
        return record

    def check_status(self) -> dict[str, Any]:
        """Check whether the recorded witness is still `ATTESTED`, `STALE`, or `FAILED`."""
        rec = self.read_record()
        if rec is None:
            return {
                "status": "STALE",
                "reason": "no_witness_recorded",
                "file_count": 0,
                "verify_cmd_sha256": "",
            }

        stored_status = str(rec.get("status") or "STALE").upper()
        if stored_status == "FAILED":
            return {
                "status": "FAILED",
                "reason": str(rec.get("reason") or "last_verification_failed"),
                "file_count": int(rec.get("file_count", 0)),
                "verify_cmd_sha256": str(rec.get("verify_cmd_sha256") or ""),
                "recorded_at_utc": rec.get("recorded_at_utc", ""),
            }
        if stored_status != "ATTESTED":
            return {
                "status": "STALE",
                "reason": str(rec.get("reason") or "witness_marked_stale"),
                "file_count": int(rec.get("file_count", 0)),
                "verify_cmd_sha256": str(rec.get("verify_cmd_sha256") or ""),
                "recorded_at_utc": rec.get("recorded_at_utc", ""),
            }

        current_baseline = self.compute_workspace_hashes()
        current_sha = _hash_baseline(current_baseline)
        if current_sha != rec.get("baseline_sha256"):
            return {
                "status": "STALE",
                "reason": "workspace_modified_after_verification",
                "file_count": len(current_baseline),
                "verify_cmd_sha256": str(rec.get("verify_cmd_sha256") or ""),
                "recorded_at_utc": rec.get("recorded_at_utc", ""),
            }

        return {
            "status": "ATTESTED",
            "reason": "workspace_matches_verified_baseline",
            "file_count": len(current_baseline),
            "verify_cmd_sha256": str(rec.get("verify_cmd_sha256") or ""),
            "recorded_at_utc": rec.get("recorded_at_utc", ""),
        }

    def get_status(self) -> str:
        """Return current witness status string (`ATTESTED`, `STALE`, or `FAILED`)."""
        return str(self.check_status()["status"])

    def mark_stale(self, reason: str = "workspace_changed") -> dict[str, Any]:
        """Explicitly mark the stored witness record as `STALE`."""
        rec = self.read_record() or {}
        updated = {
            "status": "STALE",
            "reason": reason,
            "baseline_sha256": rec.get("baseline_sha256", ""),
            "file_count": int(rec.get("file_count", 0)),
            "verify_cmd_sha256": str(rec.get("verify_cmd_sha256") or ""),
            "exit_code": int(rec.get("exit_code", 1)),
            "solution_id": str(rec.get("solution_id") or ""),
            "recorded_at_utc": utc_now_iso(),
        }
        l1_state.write_state_json(self.workspace, WITNESS_FILENAME, updated)
        return updated

    def invalidate_if_changed(self) -> dict[str, Any]:
        """Re-check workspace hashes and persist `STALE` if previously ATTESTED files changed."""
        status_info = self.check_status()
        rec = self.read_record()
        if (
            rec is not None
            and rec.get("status") == "ATTESTED"
            and status_info["status"] == "STALE"
        ):
            return self.mark_stale(status_info["reason"])
        return status_info
