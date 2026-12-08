"""Solution synthesis & ReproGate/WitnessGate verification pipeline for `muse-re`."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Mapping, Sequence

from muse_re.core.schemas import (
    EvaluationVerdict,
    FactProof,
    VerifiedSolution,
    utc_now_iso,
)
from muse_re.engine.evaluator import IndependentEvaluator
from muse_re.security.repro_gate import ReproResult, run_repro_gate
from muse_re.security.scrubber import scrub_text
from muse_re.security.taint_guard import (
    TAINT_CLEAN,
    compute_authoritative_taint,
)


class SolutionPipeline:
    """Synthesizes and verifies solutions backed strictly by CONFIRMED facts."""

    def __init__(self, workspace: str | Path) -> None:
        self.workspace = Path(workspace).resolve()

    def synthesize_and_verify(
        self,
        summary: str,
        proofs: Sequence[FactProof],
        verdicts: Sequence[EvaluationVerdict] | Mapping[str, EvaluationVerdict] | None = None,
        verify_cmd: Sequence[str] = (),
        *,
        solution_id: str | None = None,
        patch_paths: Sequence[str] = (),
        pre_fix_repro_cmd: Sequence[str] | None = None,
        expected_cmd_sha256: str | None = None,
        timeout_s: float = 30.0,
        prefer_bwrap: bool = True,
        record_telemetry: bool = True,
    ) -> VerifiedSolution:
        """Accept only CONFIRMED facts, execute ReproGate, and emit `VerifiedSolution`."""
        if verdicts is None:
            verdict_list = IndependentEvaluator(self.workspace).evaluate(proofs)
        elif isinstance(verdicts, Mapping):
            verdict_list = list(verdicts.values())
        else:
            verdict_list = list(verdicts)

        confirmed_ids_set = {
            v.fact_id for v in verdict_list if v.status == "CONFIRMED"
        }
        confirmed_proofs = [p for p in proofs if p.fact_id in confirmed_ids_set]
        confirmed_fact_ids = [p.fact_id for p in confirmed_proofs]

        sid = solution_id or (
            "sol-"
            + hashlib.sha256(
                f"{summary}|{utc_now_iso()}|{len(confirmed_fact_ids)}".encode("utf-8")
            ).hexdigest()[:12]
        )

        # Zero-speculation rule: 0 CONFIRMED facts -> explicit rejection without guessing.
        if not confirmed_fact_ids:
            return VerifiedSolution(
                solution_id=sid,
                summary=(
                    "DITOLAK (Zero-Speculation): tidak ada fakta berstatus CONFIRMED; "
                    "solusi tidak boleh dibuat dari tebakan."
                ),
                confirmed_fact_ids=[],
                patch_paths=[str(p) for p in patch_paths],
                repro_passed=False,
                repro_exit_code=1,
                verify_cmd_sha256="",
                witness_status="FAILED",
                taint_state=TAINT_CLEAN,
            )

        taint_state = compute_authoritative_taint(
            *(p.taint_state for p in confirmed_proofs)
        )

        if not verify_cmd:
            return VerifiedSolution(
                solution_id=sid,
                summary=(
                    "DITOLAK (WitnessGate): perintah verifikasi (verify_cmd) kosong "
                    "sehingga pembuktian tidak dapat dijalankan."
                ),
                confirmed_fact_ids=confirmed_fact_ids,
                patch_paths=[str(p) for p in patch_paths],
                repro_passed=False,
                repro_exit_code=1,
                verify_cmd_sha256="",
                witness_status="FAILED",
                taint_state=taint_state,
            )

        pre_fix_note = ""
        if pre_fix_repro_cmd:
            pre_res: ReproResult = run_repro_gate(
                self.workspace,
                pre_fix_repro_cmd,
                timeout_s=timeout_s,
                prefer_bwrap=prefer_bwrap,
                record_telemetry=record_telemetry,
            )
            pre_fix_note = (
                f" [pre-fix repro exit={pre_res.exit_code}, passed={pre_res.passed}]"
            )

        post_res: ReproResult = run_repro_gate(
            self.workspace,
            verify_cmd,
            expected_cmd_sha256=expected_cmd_sha256,
            timeout_s=timeout_s,
            prefer_bwrap=prefer_bwrap,
            record_telemetry=record_telemetry,
        )

        witness_status = "ATTESTED" if post_res.passed else "FAILED"
        clean_summary = scrub_text(summary.strip()) + pre_fix_note

        return VerifiedSolution(
            solution_id=sid,
            summary=clean_summary,
            confirmed_fact_ids=confirmed_fact_ids,
            patch_paths=[str(p) for p in patch_paths],
            repro_passed=post_res.passed,
            repro_exit_code=post_res.exit_code,
            verify_cmd_sha256=post_res.verify_cmd_sha256,
            witness_status=witness_status,
            taint_state=taint_state,
        )
