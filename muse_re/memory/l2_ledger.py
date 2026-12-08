"""L2 Append-only JSONL Ledger + SQLite FTS5 BM25 retrieval (`MAX_TOP_K = 5`)."""

from __future__ import annotations

import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from typing import Any, Mapping

from muse_re.core.schemas import EvaluationVerdict, FactProof
from muse_re.security.scrubber import scrub_obj, scrub_text
from muse_re.security.taint_guard import TAINT_CLEAN, normalize_taint_state

MAX_TOP_K = 5
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

_SCHEMA_SQL = (
    """
    CREATE TABLE IF NOT EXISTS ledger_entries (
        entry_id TEXT PRIMARY KEY,
        entry_type TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        taint_state TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    """,
    """
    CREATE VIRTUAL TABLE IF NOT EXISTS ledger_fts USING fts5(
        entry_id UNINDEXED,
        entry_type,
        file_path,
        content,
        tokenize = 'porter unicode61'
    );
    """,
)


def _utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def generate_ulid(ts_ms: int | None = None) -> str:
    """Generate a 26-char Crockford Base32 ULID."""
    if ts_ms is None:
        ts_ms = time.time_ns() // 1_000_000
    combined = (ts_ms << 80) | secrets.randbits(80)
    return "".join(_CROCKFORD[(combined >> (i * 5)) & 0x1F] for i in range(25, -1, -1))


def ledger_dir(workspace: str | Path) -> Path:
    """Return `<workspace>/.muse-cipher/ledger`."""
    return Path(workspace) / ".muse-cipher" / "ledger"


def ledger_jsonl_path(workspace: str | Path) -> Path:
    """Return `<workspace>/.muse-cipher/ledger/ledger.jsonl`."""
    return ledger_dir(workspace) / "ledger.jsonl"


def ledger_db_path(workspace: str | Path) -> Path:
    """Return `<workspace>/.muse-cipher/ledger/ledger_index.sqlite`."""
    return ledger_dir(workspace) / "ledger_index.sqlite"


def _open_db(workspace: str | Path) -> sqlite3.Connection:
    ldir = ledger_dir(workspace)
    ldir.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(ledger_db_path(workspace)), timeout=10.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    for stmt in _SCHEMA_SQL:
        conn.execute(stmt)
    conn.commit()
    return conn


def _append_entry(
    workspace: str | Path,
    *,
    entry_id: str,
    entry_type: str,
    payload: Mapping[str, Any],
    file_path: str = "",
    searchable_text: str = "",
    taint_state: str = TAINT_CLEAN,
) -> dict[str, Any]:
    ldir = ledger_dir(workspace)
    ldir.mkdir(parents=True, exist_ok=True)

    clean_payload = scrub_obj(dict(payload))
    eff_taint = normalize_taint_state(taint_state)
    created_at = _utc_now_iso()
    record = {
        "entry_id": entry_id,
        "entry_type": entry_type,
        "taint_state": eff_taint,
        "created_at": created_at,
        "payload": clean_payload,
    }
    raw_line = json.dumps(record, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(raw_line.encode("utf-8")).hexdigest()
    record["sha256"] = digest
    final_line = json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n"

    jpath = ledger_jsonl_path(workspace)
    with open(jpath, "a", encoding="utf-8") as fh:
        fh.write(final_line)
    try:
        os.chmod(jpath, 0o600)
    except OSError:
        pass

    clean_text = scrub_text(searchable_text or json.dumps(clean_payload, ensure_ascii=False))
    conn = _open_db(workspace)
    try:
        conn.execute(
            """
            INSERT OR REPLACE INTO ledger_entries(entry_id, entry_type, sha256, taint_state, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (entry_id, entry_type, digest, eff_taint, created_at),
        )
        conn.execute("DELETE FROM ledger_fts WHERE entry_id = ?", (entry_id,))
        conn.execute(
            """
            INSERT INTO ledger_fts(entry_id, entry_type, file_path, content)
            VALUES (?, ?, ?, ?)
            """,
            (entry_id, entry_type, scrub_text(file_path), clean_text),
        )
        conn.commit()
    finally:
        conn.close()
    return record


def append_fact_proof(workspace: str | Path, fact: FactProof) -> dict[str, Any]:
    """Persist a verified `FactProof` into the L2 ledger and FTS5 index."""
    searchable = f"{fact.claim}\n{fact.file_path}:{fact.line_start}-{fact.line_end}\n{fact.command}\n{fact.snippet}"
    return _append_entry(
        workspace,
        entry_id=fact.fact_id or generate_ulid(),
        entry_type="fact_proof",
        payload=fact.to_dict(),
        file_path=fact.file_path,
        searchable_text=searchable,
        taint_state=fact.taint_state,
    )


def append_verdict(workspace: str | Path, verdict: EvaluationVerdict) -> dict[str, Any]:
    """Persist an `EvaluationVerdict` into the L2 ledger and FTS5 index."""
    entry_id = f"verdict-{verdict.fact_id}-{generate_ulid()[:8]}"
    searchable = f"{verdict.status} {verdict.fact_id} {verdict.reason} {verdict.probe_command}"
    return _append_entry(
        workspace,
        entry_id=entry_id,
        entry_type="evaluation_verdict",
        payload=verdict.to_dict(),
        searchable_text=searchable,
        taint_state=verdict.taint_state,
    )


def append_audit(
    workspace: str | Path,
    event_type: str,
    payload: Mapping[str, Any],
    *,
    taint_state: str = TAINT_CLEAN,
    entry_id: str | None = None,
) -> dict[str, Any]:
    """Persist an audit log entry into the L2 ledger."""
    eid = entry_id or generate_ulid()
    body = {"audit_event": event_type, **dict(payload)}
    return _append_entry(
        workspace,
        entry_id=eid,
        entry_type="audit",
        payload=body,
        searchable_text=f"{event_type} {json.dumps(body, ensure_ascii=False)}",
        taint_state=taint_state,
    )


def read_all_entries(workspace: str | Path) -> list[dict[str, Any]]:
    """Read all append-only ledger records from `ledger.jsonl`."""
    jpath = ledger_jsonl_path(workspace)
    if not jpath.is_file():
        return []
    entries: list[dict[str, Any]] = []
    for line in jpath.read_text(encoding="utf-8", errors="replace").splitlines():
        raw = line.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            entries.append(obj)
    return entries


def record_exists(workspace: str | Path, entry_id: str) -> bool:
    """Return True if `entry_id` exists in the L2 ledger index."""
    if not ledger_db_path(workspace).is_file():
        return False
    conn = _open_db(workspace)
    try:
        row = conn.execute(
            "SELECT 1 FROM ledger_entries WHERE entry_id = ? LIMIT 1",
            (entry_id,),
        ).fetchone()
        return row is not None
    finally:
        conn.close()


def _sanitize_fts_query(query: str) -> str:
    tokens = re.findall(r"[A-Za-z0-9_.-]+", query)
    if not tokens:
        return ""
    return " OR ".join(f'"{tok}"' for tok in tokens[:12])


def search_ledger(
    workspace: str | Path,
    query: str,
    *,
    top_k: int = MAX_TOP_K,
) -> list[dict[str, Any]]:
    """Query L2 ledger via SQLite FTS5 BM25 ranking (strictly capped at `MAX_TOP_K = 5`)."""
    limit = max(1, min(MAX_TOP_K, int(top_k)))
    fts_expr = _sanitize_fts_query(query)
    if not fts_expr or not ledger_db_path(workspace).is_file():
        return []

    conn = _open_db(workspace)
    try:
        rows = conn.execute(
            """
            SELECT f.entry_id, f.entry_type, f.file_path, f.content,
                   bm25(ledger_fts) AS rank,
                   e.taint_state, e.created_at, e.sha256
            FROM ledger_fts AS f
            JOIN ledger_entries AS e ON e.entry_id = f.entry_id
            WHERE ledger_fts MATCH ?
            ORDER BY rank ASC
            LIMIT ?
            """,
            (fts_expr, limit),
        ).fetchall()
    finally:
        conn.close()

    return [
        {
            "entry_id": r[0],
            "entry_type": r[1],
            "file_path": r[2],
            "content": r[3],
            "bm25_score": float(r[4]),
            "taint_state": r[5],
            "created_at": r[6],
            "sha256": r[7],
        }
        for r in rows
    ]
