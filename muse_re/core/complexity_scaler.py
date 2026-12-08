"""Elastic Complexity Scaler (auto 1..100 or custom N) for `muse-re`."""

from __future__ import annotations

import math
from typing import Any, Mapping

from muse_re.core.config_loader import DEFAULT_SWARM_LIMITS, load_swarm_limits
from muse_re.core.schemas import SwarmPlan


def compute_complexity_score(
    task_spec: Mapping[str, Any] | None = None,
    repo_metrics: Mapping[str, Any] | None = None,
) -> int:
    """Compute bounded complexity score C in [0, 100].

    Formula:
        C = min(30, file_count)
          + min(25, dep_depth * 5)
          + min(25, domain_count * 5)
          + min(20, risk_weight)
    """
    spec = task_spec or {}
    metrics = repo_metrics or {}

    file_count = max(0, int(metrics.get("file_count", spec.get("file_count", 0))))
    dep_depth = max(0, int(metrics.get("dep_depth", spec.get("dep_depth", 0))))
    domain_count = max(0, int(metrics.get("domain_count", spec.get("domain_count", 0))))
    risk_weight = max(0, int(metrics.get("risk_weight", spec.get("risk_weight", 0))))

    score = (
        min(30, file_count)
        + min(25, dep_depth * 5)
        + min(25, domain_count * 5)
        + min(20, risk_weight)
    )
    return max(0, min(100, int(score)))


def _auto_workers_for_score(score: int, min_workers: int, hard_max: int) -> int:
    """Map complexity score C in [0, 100] to worker bands within [min_workers, hard_max]."""
    if score <= 15:
        raw = 1 + round((score / 15.0) * 3.0)
    elif score <= 40:
        raw = 5 + round(((score - 16) / 24.0) * 15.0)
    elif score <= 70:
        raw = 21 + round(((score - 41) / 29.0) * 39.0)
    else:
        raw = 61 + round(((score - 71) / 29.0) * 39.0)

    return max(min_workers, min(hard_max, int(raw)))


def score_and_plan(
    task_spec: Mapping[str, Any] | None,
    repo_metrics: Mapping[str, Any] | None,
    requested_workers: str | int = "auto",
    limits: Mapping[str, Any] | None = None,
) -> SwarmPlan:
    """Compute complexity score and allocate elastic worker swarm plan."""
    cfg = dict(DEFAULT_SWARM_LIMITS)
    if limits is None:
        cfg.update(load_swarm_limits())
    else:
        cfg.update(dict(limits))

    min_workers = max(1, int(cfg.get("min_workers", 1)))
    hard_max = max(min_workers, int(cfg.get("hard_max", 100)))
    wave_size = max(1, int(cfg.get("wave_size", 25)))
    max_concurrent_procs = max(1, int(cfg.get("max_concurrent_procs", 24)))

    complexity = compute_complexity_score(task_spec, repo_metrics)

    if isinstance(requested_workers, str) and requested_workers.strip().lower() == "auto":
        allocated = _auto_workers_for_score(complexity, min_workers=min_workers, hard_max=hard_max)
        mode = "auto"
        rationale = f"Auto-scaled from complexity={complexity}/100 to {allocated} workers"
    else:
        if isinstance(requested_workers, bool):
            raise ValueError("requested_workers cannot be a boolean")
        try:
            custom_n = int(requested_workers)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"Invalid requested_workers {requested_workers!r}; expected 'auto' or integer 1..{hard_max}"
            ) from exc

        if custom_n < 1 or custom_n > hard_max:
            raise ValueError(
                f"requested_workers={custom_n} out of allowed bounds [1, {hard_max}]"
            )
        allocated = custom_n
        mode = "custom"
        rationale = f"Custom worker count {allocated} validated within [1, {hard_max}]"

    waves = max(1, math.ceil(allocated / wave_size))
    return SwarmPlan(
        complexity_score=complexity,
        requested_workers=requested_workers,
        allocated_workers=allocated,
        wave_size=wave_size,
        max_concurrent_procs=min(max_concurrent_procs, allocated),
        waves=waves,
        mode=mode,
        rationale=rationale,
    )
