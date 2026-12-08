"""Zero-Speculation FactGate for `muse-re` (fail-closed evidence validator)."""

from __future__ import annotations

import hashlib
import inspect
from pathlib import Path
import re
from typing import Any, Mapping

from muse_re.core.schemas import FactProof, SpeculationRejected, utc_now_iso
from muse_re.security.scrubber import scrub_text
from muse_re.security.taint_guard import TAINT_CLEAN, normalize_taint_state

VALID_CLAIM_KINDS: frozenset[str] = frozenset(
    {"code_span", "command_output", "ast_edge", "diff_hunk", "media_metadata"}
)
_FILE_SPAN_KINDS: frozenset[str] = frozenset({"code_span", "ast_edge", "diff_hunk"})
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _norm_ws(text: str) -> str:
    return " ".join(text.split())


def _truncate_utf8_bytes(text: str, max_bytes: int) -> str:
    """Truncate text so its UTF-8 encoding never exceeds `max_bytes`."""
    if max_bytes <= 0:
        return ""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _record_rejection_to_l1(
    l1_store: Any,
    workspace: Path,
    rejected: SpeculationRejected,
) -> None:
    """Persist a `SpeculationRejected` entry into L1 dead-end store if provided."""
    if l1_store is None:
        return

    if hasattr(l1_store, "record_dead_end"):
        fn = l1_store.record_dead_end
        try:
            sig = inspect.signature(fn)
            params = sig.parameters
            accepts_kwargs = any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
            )
            kwargs: dict[str, Any] = {}
            if "workspace" in params or accepts_kwargs:
                kwargs["workspace"] = workspace
            if "hypothesis" in params or accepts_kwargs:
                kwargs["hypothesis"] = rejected.claim
            if "error_sig" in params or accepts_kwargs:
                kwargs["error_sig"] = rejected.reason
            if "claim" in params and "hypothesis" not in params:
                kwargs["claim"] = rejected.claim
            if "reason" in params and "error_sig" not in params:
                kwargs["reason"] = rejected.reason
            if "worker_id" in params or accepts_kwargs:
                kwargs["worker_id"] = rejected.worker_id
            if "source_file" in params or accepts_kwargs:
                kwargs["source_file"] = rejected.source_file
            if "timestamp_utc" in params or accepts_kwargs:
                kwargs["timestamp_utc"] = rejected.timestamp_utc
            if "status" in params or accepts_kwargs:
                kwargs["status"] = "speculation_rejected"

            if kwargs:
                fn(**kwargs)
                return
            if len(params) == 1:
                fn(rejected)
                return
            fn(rejected.claim, rejected.reason)
            return
        except (TypeError, ValueError):
            pass

    if hasattr(l1_store, "append_dead_end"):
        l1_store.append_dead_end(
            workspace,
            rejected.claim,
            rejected.reason,
            status="speculation_rejected",
            route_id=rejected.worker_id,
            timestamp_utc=rejected.timestamp_utc,
        )


def _reject(
    *,
    claim: str,
    reason: str,
    worker_id: str,
    source_file: str,
    workspace: Path,
    l1_store: Any,
) -> SpeculationRejected:
    rej = SpeculationRejected(
        claim=scrub_text(claim or "<empty-claim>"),
        reason=reason,
        worker_id=worker_id,
        source_file=source_file,
    )
    _record_rejection_to_l1(l1_store, workspace, rej)
    return rej


def _resolve_in_workspace(workspace: Path, raw_file_path: str) -> Path | None:
    """Resolve `raw_file_path` strictly inside `workspace`, rejecting traversal."""
    ws_root = workspace.resolve()
    candidate_input = Path(raw_file_path)
    candidate = (
        candidate_input.resolve()
        if candidate_input.is_absolute()
        else (ws_root / candidate_input).resolve()
    )
    try:
        candidate.relative_to(ws_root)
    except ValueError:
        return None
    return candidate


def validate_claim(
    raw_claim: Mapping[str, Any],
    workspace: str | Path,
    *,
    raw_stdout: str | None = None,
    max_snippet_bytes: int = 1536,
    l1_store: Any = None,
) -> FactProof | SpeculationRejected:
    """Validate a raw worker claim fail-closed into a `FactProof` or `SpeculationRejected`."""
    ws = Path(workspace)

    if not isinstance(raw_claim, Mapping):
        return _reject(
            claim="<non-mapping-claim>",
            reason="invalid_claim_payload",
            worker_id="",
            source_file="",
            workspace=ws,
            l1_store=l1_store,
        )

    claim = str(raw_claim.get("claim") or "").strip()
    kind = str(raw_claim.get("kind") or "").strip()
    worker_id = str(raw_claim.get("worker_id") or "").strip()
    proof_id = str(raw_claim.get("proof_id") or raw_claim.get("fact_id") or "").strip()
    timestamp_utc = str(raw_claim.get("timestamp_utc") or "").strip()
    file_path = str(raw_claim.get("file_path") or "").strip()

    if not claim:
        return _reject(
            claim="<missing-claim>",
            reason="missing_claim",
            worker_id=worker_id,
            source_file=file_path,
            workspace=ws,
            l1_store=l1_store,
        )

    if kind not in VALID_CLAIM_KINDS:
        return _reject(
            claim=claim,
            reason=f"invalid_kind:{kind or 'missing'}",
            worker_id=worker_id,
            source_file=file_path,
            workspace=ws,
            l1_store=l1_store,
        )

    if not worker_id:
        return _reject(
            claim=claim,
            reason="missing_worker_id",
            worker_id="",
            source_file=file_path,
            workspace=ws,
            l1_store=l1_store,
        )

    if not proof_id and not timestamp_utc:
        return _reject(
            claim=claim,
            reason="missing_proof_id_or_timestamp",
            worker_id=worker_id,
            source_file=file_path,
            workspace=ws,
            l1_store=l1_store,
        )

    line_start = 0
    line_end = 0
    extracted_span = ""
    raw_bytes = b""

    if kind in _FILE_SPAN_KINDS or kind == "media_metadata" or file_path:
        if not file_path:
            return _reject(
                claim=claim,
                reason="missing_file_path",
                worker_id=worker_id,
                source_file="",
                workspace=ws,
                l1_store=l1_store,
            )

        resolved_file = _resolve_in_workspace(ws, file_path)
        if resolved_file is None:
            return _reject(
                claim=claim,
                reason="path_outside_workspace",
                worker_id=worker_id,
                source_file=file_path,
                workspace=ws,
                l1_store=l1_store,
            )

        if not resolved_file.is_file():
            return _reject(
                claim=claim,
                reason="file_not_found",
                worker_id=worker_id,
                source_file=file_path,
                workspace=ws,
                l1_store=l1_store,
            )

        raw_bytes = resolved_file.read_bytes()
        raw_lines = raw_bytes.splitlines()
        total_lines = len(raw_lines) if raw_lines else (1 if len(raw_bytes) > 0 else 0)

        raw_line_start = raw_claim.get("line_start")
        raw_line_end = raw_claim.get("line_end")
        if kind == "media_metadata" and raw_line_start is None and raw_line_end is None:
            line_start = 1 if total_lines > 0 else 0
            line_end = 1 if total_lines > 0 else 0
        else:
            if isinstance(raw_line_start, bool) or isinstance(raw_line_end, bool):
                return _reject(
                    claim=claim,
                    reason="invalid_line_bounds",
                    worker_id=worker_id,
                    source_file=file_path,
                    workspace=ws,
                    l1_store=l1_store,
                )
            try:
                line_start = int(raw_line_start)  # type: ignore[arg-type]
                line_end = int(raw_line_end)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                return _reject(
                    claim=claim,
                    reason="invalid_line_bounds",
                    worker_id=worker_id,
                    source_file=file_path,
                    workspace=ws,
                    l1_store=l1_store,
                )

            if kind == "media_metadata" and total_lines == 0:
                if (line_start, line_end) not in {(0, 0), (1, 1)}:
                    return _reject(
                        claim=claim,
                        reason="line_range_out_of_bounds",
                        worker_id=worker_id,
                        source_file=file_path,
                        workspace=ws,
                        l1_store=l1_store,
                    )
            elif line_start < 1 or line_start > line_end or line_end > total_lines:
                return _reject(
                    claim=claim,
                    reason="line_range_out_of_bounds",
                    worker_id=worker_id,
                    source_file=file_path,
                    workspace=ws,
                    l1_store=l1_store,
                )

        # Normalize stored file_path relative to workspace for deterministic keys.
        file_path = resolved_file.relative_to(ws.resolve()).as_posix()
        extracted_span = (
            b"\n".join(raw_lines[line_start - 1 : line_end]).decode("utf-8", errors="replace")
            if (line_start >= 1 and total_lines > 0)
            else ""
        )

    raw_snippet = raw_claim.get("output_snippet")
    if raw_snippet is None:
        raw_snippet = raw_claim.get("snippet")
    snippet_text = str(raw_snippet) if raw_snippet is not None else ""

    if kind == "code_span" and snippet_text:
        actual_norm = _norm_ws(scrub_text(extracted_span))
        snippet_norm = _norm_ws(scrub_text(snippet_text))
        if snippet_norm and (not actual_norm or snippet_norm not in actual_norm):
            return _reject(
                claim=claim,
                reason="snippet_content_mismatch",
                worker_id=worker_id,
                source_file=file_path,
                workspace=ws,
                l1_store=l1_store,
            )

    stdout_sha256 = str(raw_claim.get("stdout_sha256") or "").strip().lower()
    if stdout_sha256 and not _SHA256_HEX_RE.match(stdout_sha256):
        return _reject(
            claim=claim,
            reason="invalid_stdout_sha256_format",
            worker_id=worker_id,
            source_file=file_path,
            workspace=ws,
            l1_store=l1_store,
        )

    command = str(raw_claim.get("command") or "").strip()

    if kind == "media_metadata":
        if not stdout_sha256:
            return _reject(
                claim=claim,
                reason="missing_stdout_sha256",
                worker_id=worker_id,
                source_file=file_path,
                workspace=ws,
                l1_store=l1_store,
            )
        file_sha = hashlib.sha256(raw_bytes).hexdigest()
        raw_out_sha = (
            hashlib.sha256(raw_stdout.encode("utf-8")).hexdigest()
            if raw_stdout is not None
            else None
        )
        if stdout_sha256 != file_sha and (
            raw_out_sha is None or stdout_sha256 != raw_out_sha
        ):
            return _reject(
                claim=claim,
                reason="stdout_sha256_mismatch",
                worker_id=worker_id,
                source_file=file_path,
                workspace=ws,
                l1_store=l1_store,
            )
    elif kind == "command_output":
        if not command:
            return _reject(
                claim=claim,
                reason="missing_command",
                worker_id=worker_id,
                source_file=file_path,
                workspace=ws,
                l1_store=l1_store,
            )
        if raw_stdout is None:
            return _reject(
                claim=claim,
                reason="missing_command_output",
                worker_id=worker_id,
                source_file=file_path,
                workspace=ws,
                l1_store=l1_store,
            )
        if not stdout_sha256:
            return _reject(
                claim=claim,
                reason="missing_stdout_sha256",
                worker_id=worker_id,
                source_file=file_path,
                workspace=ws,
                l1_store=l1_store,
            )
        actual_sha = hashlib.sha256(raw_stdout.encode("utf-8")).hexdigest()
        if actual_sha != stdout_sha256:
            return _reject(
                claim=claim,
                reason="stdout_sha256_mismatch",
                worker_id=worker_id,
                source_file=file_path,
                workspace=ws,
                l1_store=l1_store,
            )
        if snippet_text and (
            _norm_ws(scrub_text(snippet_text))
            not in _norm_ws(scrub_text(raw_stdout))
        ):
            return _reject(
                claim=claim,
                reason="snippet_content_mismatch",
                worker_id=worker_id,
                source_file=file_path,
                workspace=ws,
                l1_store=l1_store,
            )
    elif stdout_sha256 and raw_stdout is not None:
        actual_sha = hashlib.sha256(raw_stdout.encode("utf-8")).hexdigest()
        if actual_sha != stdout_sha256:
            return _reject(
                claim=claim,
                reason="stdout_sha256_mismatch",
                worker_id=worker_id,
                source_file=file_path,
                workspace=ws,
                l1_store=l1_store,
            )

    if not snippet_text:
        if raw_stdout is not None:
            snippet_text = raw_stdout
        elif extracted_span:
            snippet_text = extracted_span

    clean_snippet = scrub_text(snippet_text)
    bounded_snippet = _truncate_utf8_bytes(clean_snippet, max_snippet_bytes)
    clean_claim = scrub_text(claim)

    raw_taint = raw_claim.get("taint_state")
    if raw_claim.get("external_input") is True:
        taint_state = normalize_taint_state("tainted_external")
    elif raw_taint is None:
        taint_state = TAINT_CLEAN
    else:
        taint_state = normalize_taint_state(raw_taint)

    ts = timestamp_utc or utc_now_iso()
    if not proof_id:
        digest = hashlib.sha256(
            f"{worker_id}|{kind}|{file_path}:{line_start}-{line_end}|{clean_claim}|{ts}".encode(
                "utf-8"
            )
        ).hexdigest()[:12]
        proof_id = f"proof-{digest}"

    exit_code_raw = raw_claim.get("exit_code", 0)
    try:
        exit_code = int(exit_code_raw)
    except (TypeError, ValueError):
        exit_code = 0

    return FactProof(
        fact_id=proof_id,
        claim=clean_claim,
        file_path=file_path,
        line_start=line_start,
        line_end=line_end,
        snippet=bounded_snippet,
        command=scrub_text(str(raw_claim.get("command") or "")),
        exit_code=exit_code,
        stdout_sha256=stdout_sha256,
        worker_id=worker_id,
        taint_state=taint_state,
        timestamp_utc=ts,
    )
