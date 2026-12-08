"""L1 State Store (`<workspace>/.muse-cipher/state/`) for `muse-re`.

Enforces:
- 16 KB (`MAX_JSON_BYTES = 16384`) size limit per L1 JSON file
- Max 50 active lines (`MAX_DEAD_ENDS = 50`) in `dead_ends.jsonl`
- Monotonic sticky taint state (`taint_guard`)
- Secret/PII scrubbing before atomic persistence (`0o600`)
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
from pathlib import Path
import threading
from typing import Any, Mapping
import uuid

from muse_re.security.scrubber import scrub_obj, scrub_text
from muse_re.security.taint_guard import TAINT_CLEAN, read_taint, write_taint

MAX_JSON_BYTES = 16384
MAX_DEAD_ENDS = 50
MAX_ERROR_SIG_CHARS = 200
DEAD_ENDS_FILENAME = "dead_ends.jsonl"


def _utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def state_dir(workspace: str | Path) -> Path:
    """Return `<workspace>/.muse-cipher/state`."""
    return Path(workspace) / ".muse-cipher" / "state"


def compute_fingerprint(hypothesis: str, error_sig: str) -> str:
    """Compute a deterministic 12-char lowercase hex SHA-256 fingerprint."""
    raw = f"{hypothesis}\0{error_sig}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:12]


def _atomic_write_text(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(
        f".{path.name}.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}.tmp"
    )
    tmp_path.write_text(text, encoding="utf-8")
    os.chmod(tmp_path, mode)
    os.replace(tmp_path, path)


def write_state_json(
    workspace: str | Path,
    filename: str,
    data: Mapping[str, Any],
) -> Path:
    """Scrub and atomically write an L1 JSON state file within the 16 KB limit."""
    if "/" in filename or "\\" in filename or not filename.endswith(".json"):
        raise ValueError(f"Invalid L1 JSON filename: {filename!r}")
    cleaned = scrub_obj(dict(data))
    encoded = json.dumps(cleaned, indent=2, ensure_ascii=False) + "\n"
    size_bytes = len(encoded.encode("utf-8"))
    if size_bytes > MAX_JSON_BYTES:
        raise ValueError(
            f"L1 state file {filename!r} exceeds {MAX_JSON_BYTES} bytes ({size_bytes} bytes)"
        )
    target = state_dir(workspace) / filename
    _atomic_write_text(target, encoded, mode=0o600)
    return target


def read_state_json(
    workspace: str | Path,
    filename: str,
    default: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Read an L1 JSON state file, returning `default` if absent."""
    target = state_dir(workspace) / filename
    if not target.is_file():
        return default
    data = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"L1 state file {filename!r} must contain a JSON object")
    return data


def read_dead_ends(workspace: str | Path) -> list[dict[str, Any]]:
    """Read all recorded entries from `dead_ends.jsonl`."""
    path = state_dir(workspace) / DEAD_ENDS_FILENAME
    if not path.is_file():
        return []
    items: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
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


def replace_dead_ends(workspace: str | Path, entries: list[dict[str, Any]]) -> Path:
    """Atomically rewrite `dead_ends.jsonl` capped at `MAX_DEAD_ENDS`."""
    bounded = [scrub_obj(dict(item)) for item in entries[-MAX_DEAD_ENDS:]]
    lines = [json.dumps(item, separators=(",", ":"), ensure_ascii=False) for item in bounded]
    content = ("\n".join(lines) + "\n") if lines else ""
    target = state_dir(workspace) / DEAD_ENDS_FILENAME
    _atomic_write_text(target, content, mode=0o600)
    return target


def append_dead_end(
    workspace: str | Path,
    hypothesis: str,
    error_sig: str,
    *,
    status: str = "blocked",
    route_id: str = "",
    timestamp_utc: str | None = None,
) -> dict[str, Any]:
    """Append a scrubbed dead-end record, evicting the oldest if exceeding 50 lines."""
    clean_hyp = scrub_text(hypothesis.strip())
    clean_sig = scrub_text(error_sig.strip())[:MAX_ERROR_SIG_CHARS]
    fp = compute_fingerprint(clean_hyp, clean_sig)
    entry = {
        "fingerprint": fp,
        "hypothesis": clean_hyp,
        "error_sig": clean_sig,
        "status": status,
        "route_id": route_id,
        "timestamp_utc": timestamp_utc or _utc_now_iso(),
    }
    existing = read_dead_ends(workspace)
    # Deduplicate by fingerprint while moving latest to the tail.
    filtered = [item for item in existing if item.get("fingerprint") != fp]
    filtered.append(entry)
    replace_dead_ends(workspace, filtered)
    return entry


def get_taint_state(workspace: str | Path) -> str:
    """Return authoritative L1 taint state (`clean` or `tainted_external`)."""
    return read_taint(workspace)


def set_taint_state(
    workspace: str | Path,
    state: str = TAINT_CLEAN,
    *,
    source: str = "",
) -> str:
    """Monotonically update L1 taint state."""
    return write_taint(workspace, state, source=source)
