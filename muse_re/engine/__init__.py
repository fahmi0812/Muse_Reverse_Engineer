"""Zero-Speculation Engine, Independent Evaluator, Friendly Presenter, and Universal RE."""

from __future__ import annotations

from muse_re.engine.evaluator import IndependentEvaluator
from muse_re.engine.fact_gate import VALID_CLAIM_KINDS, validate_claim
from muse_re.engine.friendly_presenter import (
    JARGON_GLOSSARY,
    FriendlyPresenter,
    present_blueprint,
    present_maintenance,
    present_run_summary,
    simplify_text,
)
from muse_re.engine.reducer import proof_dedup_key, reduce_wave
from muse_re.engine.solution_pipeline import SolutionPipeline
from muse_re.engine.universal_re import UniversalReverseEngineer, reverse_engineer_artifact

__all__ = [
    "FriendlyPresenter",
    "IndependentEvaluator",
    "JARGON_GLOSSARY",
    "SolutionPipeline",
    "UniversalReverseEngineer",
    "VALID_CLAIM_KINDS",
    "present_blueprint",
    "present_maintenance",
    "present_run_summary",
    "proof_dedup_key",
    "reduce_wave",
    "reverse_engineer_artifact",
    "simplify_text",
    "validate_claim",
]
