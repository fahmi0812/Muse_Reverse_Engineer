"""Map-Reduce consensus reducer for `muse-re` (deterministic dedup <= 8 KB)."""

from __future__ import annotations

from dataclasses import replace
import hashlib
from typing import Sequence

from muse_re.core.schemas import FactProof, VerifiedFactLedger
from muse_re.security.scrubber import scrub_text
from muse_re.security.taint_guard import TAINT_CLEAN, compute_authoritative_taint


def proof_dedup_key(proof: FactProof) -> str:
    """Compute canonical deduplication SHA-256 key for a `FactProof`."""
    span = f"{proof.file_path}:{proof.line_start}-{proof.line_end}"
    normalized_claim = " ".join(proof.claim.strip().lower().split())
    raw = f"{span}|{normalized_claim}|{proof.stdout_sha256}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _truncate_utf8(text: str, max_bytes: int) -> str:
    if max_bytes <= 0:
        return ""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    return raw[:max_bytes].decode("utf-8", errors="ignore")


def reduce_wave(
    proofs: Sequence[FactProof],
    *,
    max_digest_bytes: int = 8192,
    wave_id: int | str = 1,
) -> VerifiedFactLedger:
    """Deduplicate verified `FactProof` entries and synthesize a bounded ledger digest."""
    grouped: dict[str, list[FactProof]] = {}
    for proof in proofs:
        key = proof_dedup_key(proof)
        grouped.setdefault(key, []).append(proof)

    unique_facts: list[FactProof] = []
    support_counts: dict[str, int] = {}
    all_taints: list[str] = []

    for key, bucket in grouped.items():
        merged_taint = compute_authoritative_taint(*(p.taint_state for p in bucket))
        all_taints.append(merged_taint)
        rep = bucket[0]
        if rep.taint_state != merged_taint:
            rep = replace(rep, taint_state=merged_taint)
        unique_facts.append(rep)
        support_counts[key] = len(bucket)

    ledger_taint = (
        compute_authoritative_taint(*all_taints) if all_taints else TAINT_CLEAN
    )
    dedup_count = max(0, len(proofs) - len(unique_facts))

    header = (
        f"Wave {wave_id} | facts={len(unique_facts)} | dedup={dedup_count} "
        f"| taint={ledger_taint}"
    )
    lines: list[str] = [header]
    used_bytes = len(header.encode("utf-8"))

    for idx, fact in enumerate(unique_facts, start=1):
        key = proof_dedup_key(fact)
        sup = support_counts.get(key, 1)
        loc = (
            f"{fact.file_path}:{fact.line_start}-{fact.line_end}"
            if fact.file_path
            else (fact.command or "command")
        )
        preview = scrub_text(" ".join(fact.snippet.split()))[:140]
        entry_line = (
            f"[{idx}] (support={sup}, id={fact.fact_id}, taint={fact.taint_state}) "
            f"{loc} -> {scrub_text(fact.claim)}"
        )
        if preview:
            entry_line += f" | {preview}"

        candidate_bytes = len(("\n" + entry_line).encode("utf-8"))
        if used_bytes + candidate_bytes > max_digest_bytes:
            omitted = len(unique_facts) - idx + 1
            tail = f"... (+{omitted} more facts truncated to fit {max_digest_bytes}B)"
            if used_bytes + len(("\n" + tail).encode("utf-8")) <= max_digest_bytes:
                lines.append(tail)
            break
        lines.append(entry_line)
        used_bytes += candidate_bytes

    digest_text = _truncate_utf8("\n".join(lines), max_digest_bytes)
    digest_bytes = len(digest_text.encode("utf-8"))

    return VerifiedFactLedger(
        wave_id=str(wave_id),
        confirmed_facts=unique_facts,
        dedup_count=dedup_count,
        digest_text=digest_text,
        digest_bytes=digest_bytes,
        taint_state=ledger_taint,
    )
