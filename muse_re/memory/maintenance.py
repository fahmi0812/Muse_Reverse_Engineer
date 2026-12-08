"""Autonomous Memory Slimmer (10h) and Session Compactor (24h) for `muse-re`."""

from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
from typing import Any

from muse_re.core.schemas import MaintenanceReport
from muse_re.memory import l1_state, l4_curated
from muse_re.security.scrubber import scrub_obj, scrub_text
from muse_re.security.taint_guard import TAINT_CLEAN, read_taint

MAINTENANCE_STATE_FILENAME = "maintenance_state.json"


def _as_utc(now_utc: datetime.datetime | None) -> datetime.datetime:
    if now_utc is None:
        return datetime.datetime.now(datetime.timezone.utc)
    if now_utc.tzinfo is None:
        return now_utc.replace(tzinfo=datetime.timezone.utc)
    return now_utc.astimezone(datetime.timezone.utc)


def _to_iso(dt: datetime.datetime) -> str:
    return dt.astimezone(datetime.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse_iso(raw: Any) -> datetime.datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    norm = raw.strip()
    if norm.endswith("Z"):
        norm = norm[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(norm)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _norm_claim_key(entry: dict[str, Any]) -> str:
    text = str(entry.get("claim") or entry.get("summary") or entry.get("rule") or entry.get("id") or "")
    return " ".join(text.strip().lower().split())


def prune_irrelevant_memory(
    workspace: str | Path,
    *,
    now_utc: datetime.datetime | None = None,
    interval_hours: int = 10,
) -> dict[str, int]:
    """Prune stale, duplicate, disputed, and irrelevant entries in L1 and L4.

    Always preserves active verified facts (`status == 'active'`).
    """
    now = _as_utc(now_utc)
    cutoff = now - datetime.timedelta(hours=max(1, int(interval_hours)))

    pruned_l1 = 0
    dead_ends = l1_state.read_dead_ends(workspace)
    kept_dead_ends: list[dict[str, Any]] = []
    seen_fps: set[str] = set()
    for item in dead_ends:
        fp = str(item.get("fingerprint") or "")
        status = str(item.get("status", "blocked")).lower()
        ts = _parse_iso(item.get("timestamp_utc"))
        if status in {"resolved", "obsolete", "irrelevant", "stale"}:
            pruned_l1 += 1
            continue
        if ts is not None and ts < cutoff and status != "pinned":
            pruned_l1 += 1
            continue
        if fp and fp in seen_fps:
            pruned_l1 += 1
            continue
        if fp:
            seen_fps.add(fp)
        kept_dead_ends.append(item)

    if pruned_l1 > 0:
        l1_state.replace_dead_ends(workspace, kept_dead_ends)

    pruned_l4 = 0
    active_facts_kept = 0
    current_taint = read_taint(workspace)

    for store_name in ("facts", "rules", "sim"):
        entries = l4_curated.read_store(workspace, store_name)
        if not entries:
            continue
        kept_entries: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        seen_claims: set[str] = set()
        store_pruned = 0
        for entry in entries:
            status = str(entry.get("status", "active")).lower()
            verdict = str(entry.get("verdict", "")).upper()
            eid = str(entry.get("id") or "")
            ckey = _norm_claim_key(entry)

            is_irrelevant = (
                status in {"stale", "archived", "deprecated", "disputed", "irrelevant"}
                or verdict in {"DISPUTED", "REJECTED", "SPECULATION_REJECTED"}
                or bool(entry.get("irrelevant", False))
            )
            if is_irrelevant:
                store_pruned += 1
                continue

            if eid and eid in seen_ids:
                store_pruned += 1
                continue
            if ckey and ckey in seen_claims:
                store_pruned += 1
                continue

            if eid:
                seen_ids.add(eid)
            if ckey:
                seen_claims.add(ckey)
            kept_entries.append(entry)
            if store_name == "facts" and status == "active":
                active_facts_kept += 1

        if len(kept_entries) != len(entries) and current_taint == TAINT_CLEAN:
            l4_curated.write_store_entries(
                workspace, store_name, kept_entries, taint_state=TAINT_CLEAN
            )
            pruned_l4 += store_pruned

    return {
        "pruned_l1_entries": pruned_l1,
        "pruned_l4_entries": pruned_l4,
        "active_facts_kept": active_facts_kept,
    }


def _extract_session_timestamp(path: Path, raw_records: list[dict[str, Any]]) -> datetime.datetime:
    for rec in reversed(raw_records):
        for key in ("updated_at", "timestamp_utc", "created_at", "timestamp"):
            parsed = _parse_iso(rec.get(key))
            if parsed is not None:
                return parsed
    return datetime.datetime.fromtimestamp(path.stat().st_mtime, tz=datetime.timezone.utc)


def _extract_facts_and_decisions(raw_records: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    decisions: list[str] = []
    facts: list[str] = []
    for rec in raw_records:
        for dkey in ("decision", "decisions"):
            val = rec.get(dkey)
            if isinstance(val, str) and val.strip():
                decisions.append(scrub_text(val.strip()))
            elif isinstance(val, list):
                decisions.extend(scrub_text(str(x).strip()) for x in val if str(x).strip())
        for fkey in ("verified_fact", "verified_facts", "fact", "facts"):
            val = rec.get(fkey)
            if isinstance(val, str) and val.strip():
                facts.append(scrub_text(val.strip()))
            elif isinstance(val, list):
                facts.extend(scrub_text(str(x).strip()) for x in val if str(x).strip())
        # Also harvest explicitly marked messages
        role = str(rec.get("role", "")).lower()
        content = str(rec.get("content") or rec.get("text") or "").strip()
        if content:
            low = content.lower()
            if "keputusan" in low or "decided" in low or "decision:" in low:
                decisions.append(scrub_text(content[:240]))
            elif role == "fact" or "factproof" in low or "terverifikasi" in low:
                facts.append(scrub_text(content[:240]))

    # Deduplicate preserving order
    dedup_decisions = list(dict.fromkeys(decisions))[:20]
    dedup_facts = list(dict.fromkeys(facts))[:20]
    return dedup_decisions, dedup_facts


def compact_all_sessions(
    workspace: str | Path,
    *,
    now_utc: datetime.datetime | None = None,
    interval_hours: int = 24,
) -> dict[str, int]:
    """Compact all chat sessions older than `interval_hours` (24h) into concise fact digests."""
    now = _as_utc(now_utc)
    cutoff = now - datetime.timedelta(hours=max(1, int(interval_hours)))
    sessions_dir = Path(workspace) / ".muse-cipher" / "sessions"
    if not sessions_dir.is_dir():
        return {"compacted_sessions": 0}

    compacted_dir = sessions_dir / "compacted"
    compacted_count = 0

    for fpath in sorted(sessions_dir.iterdir()):
        if not fpath.is_file() or fpath.suffix not in {".json", ".jsonl"}:
            continue

        raw_records: list[dict[str, Any]] = []
        already_compacted = False
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
            if fpath.suffix == ".json":
                obj = json.loads(text)
                if isinstance(obj, dict):
                    if obj.get("compacted") is True:
                        already_compacted = True
                    messages = obj.get("messages")
                    if isinstance(messages, list):
                        raw_records = [m for m in messages if isinstance(m, dict)]
                    raw_records.append(obj)
                elif isinstance(obj, list):
                    raw_records = [m for m in obj if isinstance(m, dict)]
            else:
                for line in text.splitlines():
                    s = line.strip()
                    if not s:
                        continue
                    item = json.loads(s)
                    if isinstance(item, dict):
                        if item.get("compacted") is True and len(text.splitlines()) == 1:
                            already_compacted = True
                        raw_records.append(item)
        except (OSError, json.JSONDecodeError):
            continue

        if already_compacted:
            continue

        session_ts = _extract_session_timestamp(fpath, raw_records)
        if session_ts > cutoff:
            continue

        decisions, facts = _extract_facts_and_decisions(raw_records)
        summary_obj = scrub_obj(
            {
                "session_id": fpath.stem,
                "compacted": True,
                "compacted_at_utc": _to_iso(now),
                "source_timestamp_utc": _to_iso(session_ts),
                "original_event_count": len(raw_records),
                "key_decisions": decisions,
                "verified_facts": facts,
                "summary": (
                    f"Sesi {fpath.stem} diringkas: {len(decisions)} keputusan penting, "
                    f"{len(facts)} fakta terverifikasi (dari {len(raw_records)} catatan)."
                ),
            }
        )

        compacted_dir.mkdir(parents=True, exist_ok=True)
        out_archive = compacted_dir / f"{fpath.stem}.compact.json"
        out_archive.write_text(json.dumps(summary_obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        try:
            os.chmod(out_archive, 0o600)
        except OSError:
            pass

        # Compact the original session file in place so storage & context stay lightweight.
        if fpath.suffix == ".json":
            fpath.write_text(json.dumps(summary_obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        else:
            fpath.write_text(
                json.dumps(summary_obj, separators=(",", ":"), ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        compacted_count += 1

    return {"compacted_sessions": compacted_count}


def run_due_maintenance(
    workspace: str | Path,
    *,
    now_utc: datetime.datetime | None = None,
    prune_hours: int = 10,
    compact_hours: int = 24,
) -> MaintenanceReport:
    """Check `maintenance_state.json` and run due 10h prune and/or 24h session compaction."""
    now = _as_utc(now_utc)
    state = l1_state.read_state_json(workspace, MAINTENANCE_STATE_FILENAME, default={}) or {}

    last_prune = _parse_iso(state.get("last_prune_utc"))
    last_compact = _parse_iso(state.get("last_compact_utc"))

    prune_due = last_prune is None or (now - last_prune) >= datetime.timedelta(hours=prune_hours)
    compact_due = last_compact is None or (now - last_compact) >= datetime.timedelta(
        hours=compact_hours
    )

    pruned_l1 = 0
    pruned_l4 = 0
    active_facts_kept = sum(
        1 for f in l4_curated.read_store(workspace, "facts") if f.get("status", "active") == "active"
    )
    compacted_sessions = 0

    if prune_due:
        res_p = prune_irrelevant_memory(workspace, now_utc=now, interval_hours=prune_hours)
        pruned_l1 = res_p["pruned_l1_entries"]
        pruned_l4 = res_p["pruned_l4_entries"]
        active_facts_kept = res_p["active_facts_kept"]
        last_prune = now

    if compact_due:
        res_c = compact_all_sessions(workspace, now_utc=now, interval_hours=compact_hours)
        compacted_sessions = res_c["compacted_sessions"]
        last_compact = now

    assert last_prune is not None and last_compact is not None
    next_prune = last_prune + datetime.timedelta(hours=prune_hours)
    next_compact = last_compact + datetime.timedelta(hours=compact_hours)

    new_state = {
        "last_prune_utc": _to_iso(last_prune),
        "last_compact_utc": _to_iso(last_compact),
        "next_prune_due_utc": _to_iso(next_prune),
        "next_compact_due_utc": _to_iso(next_compact),
        "last_checked_utc": _to_iso(now),
    }
    l1_state.write_state_json(workspace, MAINTENANCE_STATE_FILENAME, new_state)

    return MaintenanceReport(
        ran_prune=prune_due,
        ran_compact=compact_due,
        pruned_l1_entries=pruned_l1,
        pruned_l4_entries=pruned_l4,
        compacted_sessions=compacted_sessions,
        active_facts_kept=active_facts_kept,
        checked_at_utc=_to_iso(now),
        next_prune_due_utc=_to_iso(next_prune),
        next_compact_due_utc=_to_iso(next_compact),
    )
