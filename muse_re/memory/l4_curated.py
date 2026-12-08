"""L4 Curated Memory store (`<workspace>/.muse-cipher/memory/{facts,rules,sim}.jsonl`).

Enforces:
- Physically separated stores with caps: `facts` <= 200, `rules` <= 200, `sim` <= 100
- Staged proposal buffering -> atomic commit (`0o600`)
- Sticky Taint Guard (`TaintViolationError`, `exit_code = 12`) blocking tainted writes
- Secret/PII scrubbing prior to serialization
"""

from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
import re
import threading
from typing import Any, Mapping
import uuid

from muse_re.memory import l2_ledger
from muse_re.security.scrubber import scrub_obj
from muse_re.security.taint_guard import (
    TAINT_CLEAN,
    TaintViolationError,
    assert_clean_for_l4,
    read_taint,
)

STORE_LIMITS: dict[str, int] = {
    "facts": 200,
    "rules": 200,
    "sim": 100,
}

STORE_FILENAMES: dict[str, str] = {
    "facts": "facts.jsonl",
    "rules": "rules.jsonl",
    "sim": "sim.jsonl",
}

VALID_OPS: frozenset[str] = frozenset({"add", "deprecate", "bump_helpful", "bump_harmful"})
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")


def _utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _validate_run_id(run_id: str) -> str:
    if not isinstance(run_id, str) or not _RUN_ID_RE.match(run_id):
        raise ValueError(f"Invalid run_id {run_id!r}")
    return run_id


def memory_dir(workspace: str | Path) -> Path:
    """Return `<workspace>/.muse-cipher/memory`."""
    return Path(workspace) / ".muse-cipher" / "memory"


def store_path(workspace: str | Path, target_store: str) -> Path:
    """Return path to `facts.jsonl`, `rules.jsonl`, or `sim.jsonl`."""
    if target_store not in STORE_FILENAMES:
        raise ValueError(
            f"Invalid target_store {target_store!r}; expected one of {tuple(STORE_FILENAMES)}"
        )
    return memory_dir(workspace) / STORE_FILENAMES[target_store]


def proposals_path(workspace: str | Path, run_id: str) -> Path:
    """Return `<workspace>/.muse-cipher/runs/<run_id>/l4_proposals.jsonl`."""
    safe_id = _validate_run_id(run_id)
    return Path(workspace) / ".muse-cipher" / "runs" / safe_id / "l4_proposals.jsonl"


def committed_path(workspace: str | Path, run_id: str) -> Path:
    """Return `<workspace>/.muse-cipher/runs/<run_id>/l4_committed.json`."""
    safe_id = _validate_run_id(run_id)
    return Path(workspace) / ".muse-cipher" / "runs" / safe_id / "l4_committed.json"


def _atomic_write_text(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(
        f".{path.name}.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}.tmp"
    )
    tmp_path.write_text(text, encoding="utf-8")
    os.chmod(tmp_path, mode)
    os.replace(tmp_path, path)


def read_store(workspace: str | Path, target_store: str) -> list[dict[str, Any]]:
    """Read all entries from an L4 curated store."""
    spath = store_path(workspace, target_store)
    if not spath.is_file():
        return []
    items: list[dict[str, Any]] = []
    for line in spath.read_text(encoding="utf-8", errors="replace").splitlines():
        raw = line.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            items.append(obj)
    return items


def write_store_entries(
    workspace: str | Path,
    target_store: str,
    entries: list[dict[str, Any]],
    *,
    taint_state: str | None = None,
) -> Path:
    """Atomically write entries (`0o600`) to an L4 store after Sticky Taint Guard check."""
    effective_taint = taint_state if taint_state is not None else read_taint(workspace)
    assert_clean_for_l4(effective_taint, context=f"L4 store write ({target_store})")

    limit = STORE_LIMITS[target_store]
    active_count = sum(1 for e in entries if e.get("status", "active") == "active")
    if active_count > limit:
        raise ValueError(
            f"L4 store {target_store!r} active count {active_count} exceeds limit {limit}"
        )

    cleaned = [scrub_obj(dict(e)) for e in entries]
    lines = [json.dumps(e, separators=(",", ":"), ensure_ascii=False) for e in cleaned]
    content = ("\n".join(lines) + "\n") if lines else ""
    spath = store_path(workspace, target_store)
    _atomic_write_text(spath, content, mode=0o600)
    return spath


def stage_proposal(
    workspace: str | Path,
    run_id: str,
    target_store: str,
    entry_id: str,
    payload: Mapping[str, Any],
    *,
    source_tx_id: str = "",
    op: str = "add",
) -> dict[str, Any]:
    """Buffer an L4 memory mutation proposal for later atomic host commit."""
    if target_store not in STORE_FILENAMES:
        raise ValueError(f"Invalid target_store {target_store!r}")
    if op not in VALID_OPS:
        raise ValueError(f"Invalid L4 proposal op {op!r}")
    if not entry_id or not isinstance(entry_id, str):
        raise ValueError("entry_id must be a non-empty string")

    body = scrub_obj(dict(payload))
    if "id" not in body:
        body["id"] = entry_id
    if body["id"] != entry_id:
        raise ValueError(f"entry_id {entry_id!r} must match payload['id'] {body['id']!r}")

    proposal = {
        "op": op,
        "target_store": target_store,
        "entry_id": entry_id,
        "source_tx_id": source_tx_id,
        "staged_at": _utc_now_iso(),
        "payload": body,
    }
    ppath = proposals_path(workspace, run_id)
    ppath.parent.mkdir(parents=True, exist_ok=True)
    with open(ppath, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(proposal, separators=(",", ":"), ensure_ascii=False) + "\n")
    try:
        os.chmod(ppath, 0o600)
    except OSError:
        pass
    return proposal


def commit_proposals(
    workspace: str | Path,
    run_id: str,
    *,
    taint_state: str | None = None,
    verify_l2: bool = False,
) -> dict[str, Any]:
    """Atomically commit staged L4 proposals under Sticky Taint Guard (`exit 12`)."""
    effective_taint = taint_state if taint_state is not None else read_taint(workspace)
    assert_clean_for_l4(effective_taint, context=f"L4 commit run_id={run_id}")

    cpath = committed_path(workspace, run_id)
    if cpath.is_file():
        return json.loads(cpath.read_text(encoding="utf-8"))

    ppath = proposals_path(workspace, run_id)
    if not ppath.is_file():
        receipt = {
            "run_id": run_id,
            "committed_count": 0,
            "taint_state": TAINT_CLEAN,
            "committed_at": _utc_now_iso(),
        }
        _atomic_write_text(cpath, json.dumps(receipt, indent=2) + "\n", mode=0o600)
        return receipt

    staged: list[dict[str, Any]] = []
    for line in ppath.read_text(encoding="utf-8", errors="replace").splitlines():
        raw = line.strip()
        if raw:
            staged.append(json.loads(raw))

    stores: dict[str, list[dict[str, Any]]] = {
        name: read_store(workspace, name) for name in STORE_FILENAMES
    }

    committed_count = 0
    for prop in staged:
        tstore = prop["target_store"]
        eid = prop["entry_id"]
        op = prop["op"]
        payload = dict(prop["payload"])
        if payload.get("id") != eid:
            raise ValueError(f"Mismatched entry_id={eid!r} and payload['id']={payload.get('id')!r}")

        src_tx = prop.get("source_tx_id", "")
        if verify_l2 and src_tx and not l2_ledger.record_exists(workspace, src_tx):
            raise TaintViolationError(
                f"L4 commit rejected: source_tx_id={src_tx!r} not found in L2 ledger"
            )

        items = stores[tstore]
        idx = next((i for i, item in enumerate(items) if item.get("id") == eid), None)

        if op == "add":
            payload.setdefault("status", "active")
            payload.setdefault("helpful_count", 0)
            payload.setdefault("harmful_count", 0)
            payload["updated_at"] = _utc_now_iso()
            if idx is not None:
                items[idx] = payload
            else:
                active_now = sum(1 for e in items if e.get("status", "active") == "active")
                limit = STORE_LIMITS[tstore]
                if active_now >= limit:
                    raise ValueError(
                        f"L4 store {tstore!r} is full ({active_now}/{limit}); prune before adding"
                    )
                items.append(payload)
        elif op == "deprecate" and idx is not None:
            items[idx]["status"] = "stale"
            items[idx]["updated_at"] = _utc_now_iso()
        elif op == "bump_helpful" and idx is not None:
            items[idx]["helpful_count"] = int(items[idx].get("helpful_count", 0)) + 1
            items[idx]["updated_at"] = _utc_now_iso()
        elif op == "bump_harmful" and idx is not None:
            items[idx]["harmful_count"] = int(items[idx].get("harmful_count", 0)) + 1
            items[idx]["updated_at"] = _utc_now_iso()

        committed_count += 1

    for tstore, entries in stores.items():
        if entries or store_path(workspace, tstore).is_file():
            write_store_entries(workspace, tstore, entries, taint_state=TAINT_CLEAN)

    receipt = {
        "run_id": run_id,
        "committed_count": committed_count,
        "taint_state": TAINT_CLEAN,
        "committed_at": _utc_now_iso(),
    }
    _atomic_write_text(cpath, json.dumps(receipt, indent=2) + "\n", mode=0o600)
    return receipt
