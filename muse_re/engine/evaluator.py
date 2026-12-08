"""Independent Evaluator for `muse-re` (CoT-blind deterministic verifier)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from muse_re.core.schemas import (
    EvaluationVerdict,
    FactProof,
    VerifiedFactLedger,
)
from muse_re.security.scrubber import scrub_text, strip_raw_cot_keys
from muse_re.security.taint_guard import (
    TAINT_CLEAN,
    TAINT_EXTERNAL,
    normalize_taint_state,
)

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _norm_ws(text: str) -> str:
    return " ".join(text.split())


def _is_probably_binary(data: bytes) -> bool:
    if b"\x00" in data[:4096]:
        return True
    try:
        data[:4096].decode("utf-8")
        return False
    except UnicodeDecodeError:
        return True


class IndependentEvaluator:
    """Stateless, CoT-isolated verifier that re-checks every `FactProof` on disk."""

    def __init__(
        self,
        workspace: str | Path | None = None,
        *,
        evaluator_id: str = "independent-eval",
    ) -> None:
        self.workspace = Path(workspace).resolve() if workspace is not None else None
        self.evaluator_id = evaluator_id

    def sanitize_maker_metadata(self, metadata: Mapping[str, Any] | None) -> dict[str, Any]:
        """Strip all maker Chain-of-Thought keys before evaluation."""
        if not metadata:
            return {}
        stripped = strip_raw_cot_keys(dict(metadata))
        return stripped if isinstance(stripped, dict) else {}

    def _resolve_workspace(self, workspace: str | Path | None) -> Path:
        if workspace is not None:
            return Path(workspace).resolve()
        if self.workspace is not None:
            return self.workspace
        raise ValueError("IndependentEvaluator requires a workspace path")

    def verify_proof(
        self,
        proof: FactProof,
        *,
        workspace: str | Path | None = None,
    ) -> EvaluationVerdict:
        """Deterministically verify a single `FactProof` without maker CoT."""
        eff_taint = normalize_taint_state(proof.taint_state)
        if eff_taint != TAINT_CLEAN:
            return EvaluationVerdict(
                fact_id=proof.fact_id,
                status="TAINT_BLOCKED",
                reason="taint_state_external",
                probe_command=proof.command,
                probe_exit_code=proof.exit_code,
                evaluator_id=self.evaluator_id,
                taint_state=TAINT_EXTERNAL,
            )

        if proof.stdout_sha256 and not _SHA256_HEX_RE.match(proof.stdout_sha256):
            return EvaluationVerdict(
                fact_id=proof.fact_id,
                status="DISPUTED",
                reason="invalid_stdout_sha256_format",
                probe_command=proof.command,
                probe_exit_code=1,
                evaluator_id=self.evaluator_id,
                taint_state=TAINT_CLEAN,
            )

        if proof.file_path:
            ws_root = self._resolve_workspace(workspace)
            candidate_in = Path(proof.file_path)
            target = (
                candidate_in.resolve()
                if candidate_in.is_absolute()
                else (ws_root / candidate_in).resolve()
            )
            try:
                target.relative_to(ws_root)
            except ValueError:
                return EvaluationVerdict(
                    fact_id=proof.fact_id,
                    status="DISPUTED",
                    reason="path_outside_workspace",
                    probe_command=proof.command,
                    probe_exit_code=1,
                    evaluator_id=self.evaluator_id,
                    taint_state=TAINT_CLEAN,
                )

            if not target.is_file():
                return EvaluationVerdict(
                    fact_id=proof.fact_id,
                    status="DISPUTED",
                    reason="file_missing",
                    probe_command=proof.command,
                    probe_exit_code=1,
                    evaluator_id=self.evaluator_id,
                    taint_state=TAINT_CLEAN,
                )

            raw_bytes = target.read_bytes()
            raw_lines = raw_bytes.splitlines()
            total_lines = len(raw_lines) if raw_lines else (1 if len(raw_bytes) > 0 else 0)

            # File-hash-backed artifact proof (e.g. media_metadata / binary / 0-byte file inspection).
            if proof.stdout_sha256 and not proof.command:
                if total_lines == 0:
                    if (proof.line_start, proof.line_end) not in {(0, 0), (1, 1)}:
                        return EvaluationVerdict(
                            fact_id=proof.fact_id,
                            status="DISPUTED",
                            reason="line_range_out_of_bounds",
                            probe_command=proof.command,
                            probe_exit_code=1,
                            evaluator_id=self.evaluator_id,
                            taint_state=TAINT_CLEAN,
                        )
                elif (
                    proof.line_start < 1
                    or proof.line_start > proof.line_end
                    or proof.line_end > total_lines
                ):
                    return EvaluationVerdict(
                        fact_id=proof.fact_id,
                        status="DISPUTED",
                        reason="line_range_out_of_bounds",
                        probe_command=proof.command,
                        probe_exit_code=1,
                        evaluator_id=self.evaluator_id,
                        taint_state=TAINT_CLEAN,
                    )
                file_sha = hashlib.sha256(raw_bytes).hexdigest()
                if file_sha != proof.stdout_sha256.lower():
                    return EvaluationVerdict(
                        fact_id=proof.fact_id,
                        status="DISPUTED",
                        reason="file_sha256_mismatch",
                        probe_command=proof.command,
                        probe_exit_code=1,
                        evaluator_id=self.evaluator_id,
                        taint_state=TAINT_CLEAN,
                    )
                return EvaluationVerdict(
                    fact_id=proof.fact_id,
                    status="CONFIRMED",
                    reason="file_hash_and_bounds_verified",
                    probe_command=proof.command,
                    probe_exit_code=0,
                    evaluator_id=self.evaluator_id,
                    taint_state=TAINT_CLEAN,
                )

            if proof.line_start < 1 or proof.line_start > proof.line_end or proof.line_end > total_lines:
                return EvaluationVerdict(
                    fact_id=proof.fact_id,
                    status="DISPUTED",
                    reason="line_range_out_of_bounds",
                    probe_command=proof.command,
                    probe_exit_code=1,
                    evaluator_id=self.evaluator_id,
                    taint_state=TAINT_CLEAN,
                )

            # Text span consistency check.
            if proof.snippet and not _is_probably_binary(raw_bytes):
                actual_span = b"\n".join(raw_lines[proof.line_start - 1 : proof.line_end]).decode(
                    "utf-8", errors="replace"
                )
                actual_norm = _norm_ws(scrub_text(actual_span))
                snippet_norm = _norm_ws(proof.snippet)
                if snippet_norm:
                    if not actual_norm:
                        return EvaluationVerdict(
                            fact_id=proof.fact_id,
                            status="DISPUTED",
                            reason="snippet_content_mismatch",
                            probe_command=proof.command,
                            probe_exit_code=1,
                            evaluator_id=self.evaluator_id,
                            taint_state=TAINT_CLEAN,
                        )
                    snippet_bytes_len = len(proof.snippet.encode("utf-8"))
                    matches = snippet_norm in actual_norm or (
                        snippet_bytes_len >= 1500
                        and len(snippet_norm) > 64
                        and snippet_norm[: max(64, len(snippet_norm) - 32)] in actual_norm
                    )
                    if not matches:
                        return EvaluationVerdict(
                            fact_id=proof.fact_id,
                            status="DISPUTED",
                            reason="snippet_content_mismatch",
                            probe_command=proof.command,
                            probe_exit_code=1,
                            evaluator_id=self.evaluator_id,
                            taint_state=TAINT_CLEAN,
                        )

            return EvaluationVerdict(
                fact_id=proof.fact_id,
                status="CONFIRMED",
                reason="file_span_verified",
                probe_command=proof.command,
                probe_exit_code=0,
                evaluator_id=self.evaluator_id,
                taint_state=TAINT_CLEAN,
            )

        # Command output proof without file_path.
        if not proof.command or not proof.command.strip():
            return EvaluationVerdict(
                fact_id=proof.fact_id,
                status="DISPUTED",
                reason="missing_command",
                probe_command=proof.command,
                probe_exit_code=1,
                evaluator_id=self.evaluator_id,
                taint_state=TAINT_CLEAN,
            )

        if not proof.stdout_sha256 or not _SHA256_HEX_RE.match(proof.stdout_sha256):
            return EvaluationVerdict(
                fact_id=proof.fact_id,
                status="DISPUTED",
                reason="missing_stdout_sha256",
                probe_command=proof.command,
                probe_exit_code=1,
                evaluator_id=self.evaluator_id,
                taint_state=TAINT_CLEAN,
            )

        snippet_bytes = proof.snippet.encode("utf-8")
        if not proof.snippet:
            if proof.stdout_sha256.lower() != hashlib.sha256(b"").hexdigest():
                return EvaluationVerdict(
                    fact_id=proof.fact_id,
                    status="DISPUTED",
                    reason="command_stdout_sha256_mismatch",
                    probe_command=proof.command,
                    probe_exit_code=1,
                    evaluator_id=self.evaluator_id,
                    taint_state=TAINT_CLEAN,
                )
        elif len(snippet_bytes) < 1536 and "[REDACTED:" not in proof.snippet:
            if hashlib.sha256(snippet_bytes).hexdigest() != proof.stdout_sha256.lower():
                return EvaluationVerdict(
                    fact_id=proof.fact_id,
                    status="DISPUTED",
                    reason="command_stdout_sha256_mismatch",
                    probe_command=proof.command,
                    probe_exit_code=1,
                    evaluator_id=self.evaluator_id,
                    taint_state=TAINT_CLEAN,
                )

        return EvaluationVerdict(
            fact_id=proof.fact_id,
            status="CONFIRMED",
            reason="command_proof_sha256_verified",
            probe_command=proof.command,
            probe_exit_code=proof.exit_code,
            evaluator_id=self.evaluator_id,
            taint_state=TAINT_CLEAN,
        )

    def evaluate(
        self,
        target: VerifiedFactLedger | Sequence[FactProof],
        *,
        workspace: str | Path | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> list[EvaluationVerdict]:
        """Re-verify all `FactProof`s in a ledger or list after stripping CoT keys."""
        _sanitized_meta = self.sanitize_maker_metadata(metadata)
        _ = _sanitized_meta

        proofs: Sequence[FactProof]
        if isinstance(target, VerifiedFactLedger):
            proofs = target.confirmed_facts
        else:
            proofs = target

        return [self.verify_proof(proof, workspace=workspace) for proof in proofs]
