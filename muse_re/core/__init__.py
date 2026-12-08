"""Core configuration, schemas, predictive planning, and complexity scaling."""

from __future__ import annotations

from muse_re.core.complexity_scaler import SwarmPlan, compute_complexity_score, score_and_plan
from muse_re.core.config_loader import (
    load_autonomy_config,
    load_swarm_limits,
    load_yaml_file,
    parse_yaml_text,
    resolve_config_dir,
)
from muse_re.core.predictive_planner import PredictivePlanner, score_route
from muse_re.core.schemas import (
    BrowserTabHandle,
    CandidateRoute,
    EvaluationVerdict,
    FactProof,
    MaintenanceReport,
    PredictivePlan,
    ReclaimReport,
    ReusableBlueprint,
    SpeculationRejected,
    SwarmTask,
    VerifiedFactLedger,
    VerifiedSolution,
    WorkerHandle,
    WorkerResult,
)

__all__ = [
    "BrowserTabHandle",
    "CandidateRoute",
    "EvaluationVerdict",
    "FactProof",
    "MaintenanceReport",
    "PredictivePlan",
    "PredictivePlanner",
    "ReclaimReport",
    "ReusableBlueprint",
    "SpeculationRejected",
    "SwarmPlan",
    "SwarmTask",
    "VerifiedFactLedger",
    "VerifiedSolution",
    "WorkerHandle",
    "WorkerResult",
    "compute_complexity_score",
    "load_autonomy_config",
    "load_swarm_limits",
    "load_yaml_file",
    "parse_yaml_text",
    "resolve_config_dir",
    "score_and_plan",
    "score_route",
]
