"""Sticky Taint Guard & transitive taint propagation for `muse-re`."""

from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
import threading
from typing import Any, Iterable
import uuid

TAINT_CLEAN = "clean"
TAINT_EXTERNAL = "tainted_external"
TAINT_EXIT_CODE = 12

VALID_TAINT_STATES: frozenset[str] = frozenset({TAINT_CLEAN, TAINT_EXTERNAL})


class TaintViolationError(PermissionError):
    """Raised when L4 memory mutation is attempted from a tainted or unverified context."""

    exit_code: int = TAINT_EXIT_CODE


def _utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def normalize_taint_state(state: Any) -> str:
    """Normalize a taint state fail-closed (`clean` only if explicitly clean)."""
    if isinstance(state, str) and state.strip() == TAINT_CLEAN:
        return TAINT_CLEAN
    return TAINT_EXTERNAL


def compute_authoritative_taint(
    *states: str | None,
    external_inputs: bool = False,
) -> str:
    """Compute monotonic sticky taint across one or more states and external input flags."""
    if external_inputs:
        return TAINT_EXTERNAL
    for state in states:
        if state is None:
            continue
        if normalize_taint_state(state) != TAINT_CLEAN:
            return TAINT_EXTERNAL
    return TAINT_CLEAN


def _taint_file_path(workspace_or_state_dir: str | Path) -> Path:
    base = Path(workspace_or_state_dir)
    if base.name == "state" and base.parent.name == ".muse-cipher":
        return base / "taint_state.json"
    return base / ".muse-cipher" / "state" / "taint_state.json"


def read_taint(workspace_or_state_dir: str | Path) -> str:
    """Read authoritative monotonic taint state (defaults to `clean` if absent)."""
    taint_path = _taint_file_path(workspace_or_state_dir)
    if not taint_path.is_file():
        return TAINT_CLEAN
    try:
        data = json.loads(taint_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return TAINT_EXTERNAL
    if not isinstance(data, dict):
        return TAINT_EXTERNAL
    return normalize_taint_state(data.get("taint_state"))


def write_taint(
    workspace_or_state_dir: str | Path,
    new_state: str,
    *,
    source: str = "",
) -> str:
    """Monotonically persist taint state (`clean` -> `tainted_external` is sticky)."""
    taint_path = _taint_file_path(workspace_or_state_dir)
    taint_path.parent.mkdir(parents=True, exist_ok=True)
    current = read_taint(workspace_or_state_dir)
    authoritative = compute_authoritative_taint(current, normalize_taint_state(new_state))

    payload = {
        "taint_state": authoritative,
        "updated_at": _utc_now_iso(),
        "source": source,
    }
    tmp_path = taint_path.with_name(
        f".{taint_path.name}.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}.tmp"
    )
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, taint_path)
    return authoritative


def propagate_worker_taint(
    parent_taint: str,
    worker_taints: Iterable[str],
    *,
    external_inputs: bool = False,
) -> str:
    """Propagate taint transitively from parent and all swarm workers."""
    return compute_authoritative_taint(
        parent_taint,
        *list(worker_taints),
        external_inputs=external_inputs,
    )


def propagate_ledger_taint(existing_ledger_taint: str, incoming_taint: str) -> str:
    """Propagate taint monotonically into a ledger wave or transcript."""
    return compute_authoritative_taint(existing_ledger_taint, incoming_taint)


def assert_clean_for_l4(taint_state: str, context: str = "L4 memory mutation") -> None:
    """Raise `TaintViolationError(exit_code=12)` if taint is not `clean`."""
    effective = normalize_taint_state(taint_state)
    if effective != TAINT_CLEAN:
        raise TaintViolationError(
            f"Sticky taint guard blocked {context}: taint_state={effective!r} (exit {TAINT_EXIT_CODE})"
        )
