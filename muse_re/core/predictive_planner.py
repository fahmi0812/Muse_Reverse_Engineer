"""Deep Predictive Path Planner + Auto-Pivot for `muse-re`."""

from __future__ import annotations

from typing import Any, Iterable

from muse_re.core.schemas import CandidateRoute, PredictivePlan, utc_now_iso

_RISK_PENALTY: dict[str, float] = {
    "low": 1.0,
    "medium": 0.9,
    "high": 0.75,
}


def score_route(
    route: CandidateRoute,
    dead_ends: Iterable[str] | None = None,
) -> float:
    """Compute Speed x Verification Strength score for a candidate route.

    Higher scores indicate faster verified execution paths. Routes listed in
    `dead_ends` receive `-1.0` so the planner avoids known dead-end strategies.
    """
    dead_set = set(dead_ends or ())
    if route.route_id in dead_set or route.strategy in dead_set:
        return -1.0

    wall_s = max(0.05, float(route.estimated_wall_time_s))
    parallel = max(1.0, float(route.parallel_factor))
    verification = max(0.05, float(route.verification_strength))
    risk_mult = _RISK_PENALTY.get(str(route.risk_level).lower(), 0.85)

    # Speed factor scales with parallelism and inversely with estimated wall time.
    speed_score = (parallel / wall_s) * 10.0
    return round(speed_score * verification * risk_mult, 6)


def default_candidate_routes(
    goal: str,
    repo_metrics: dict[str, Any] | None = None,
) -> list[CandidateRoute]:
    """Synthesize default candidate routes tailored to goal & repository metrics."""
    metrics = repo_metrics or {}
    file_count = max(1, int(metrics.get("file_count", 10)))
    parallel_cap = max(1, min(60, file_count))

    return [
        CandidateRoute(
            route_id="route-parallel-fact-swarm",
            name="Parallel Fact-Harvest Swarm + Independent Eval",
            strategy="parallel_fact_swarm",
            estimated_wall_time_s=max(1.0, min(15.0, file_count * 0.15)),
            parallel_factor=float(parallel_cap),
            verification_strength=0.95,
            required_domains=["code", "verification"],
            risk_level="low",
            metadata={"goal_hint": goal[:120]},
        ),
        CandidateRoute(
            route_id="route-ast-targeted-probe",
            name="AST & Call-Graph Targeted Verification",
            strategy="ast_targeted_probe",
            estimated_wall_time_s=max(0.8, min(12.0, file_count * 0.22)),
            parallel_factor=float(max(1, min(16, parallel_cap // 2 or 1))),
            verification_strength=0.92,
            required_domains=["ast", "verification"],
            risk_level="low",
            metadata={"goal_hint": goal[:120]},
        ),
        CandidateRoute(
            route_id="route-sandbox-repro-direct",
            name="Direct Sandbox Reproduction & Differential Check",
            strategy="sandbox_repro_direct",
            estimated_wall_time_s=max(2.0, min(25.0, file_count * 0.35)),
            parallel_factor=4.0,
            verification_strength=0.98,
            required_domains=["sandbox", "repro"],
            risk_level="medium",
            metadata={"goal_hint": goal[:120]},
        ),
        CandidateRoute(
            route_id="route-sequential-deep-trace",
            name="Sequential Deep Trace Fallback",
            strategy="sequential_deep_trace",
            estimated_wall_time_s=max(4.0, min(40.0, file_count * 0.8)),
            parallel_factor=1.0,
            verification_strength=0.99,
            required_domains=["deep_trace"],
            risk_level="low",
            metadata={"goal_hint": goal[:120]},
        ),
    ]


class PredictivePlanner:
    """Deep Predictive Path Planner with automatic route pivoting after failures."""

    def __init__(self, auto_pivot_after_failures: int = 3) -> None:
        if auto_pivot_after_failures < 1:
            raise ValueError("auto_pivot_after_failures must be >= 1")
        self.auto_pivot_after_failures = int(auto_pivot_after_failures)

    def plan(
        self,
        goal: str,
        candidates: list[CandidateRoute] | None = None,
        dead_ends: Iterable[str] | None = None,
        repo_metrics: dict[str, Any] | None = None,
    ) -> PredictivePlan:
        """Rank candidate routes and select the fastest verified execution path."""
        routes = list(candidates) if candidates else default_candidate_routes(goal, repo_metrics)
        if not routes:
            raise ValueError("At least one CandidateRoute is required")

        dead_list = sorted(set(dead_ends or ()))
        dead_set = set(dead_list)

        scores: dict[str, float] = {}
        for route in routes:
            scores[route.route_id] = score_route(route, dead_ends=dead_set)

        viable = [r for r in routes if r.route_id not in dead_set and r.strategy not in dead_set]
        pool = viable if viable else routes
        ranked = sorted(
            pool,
            key=lambda r: (
                scores[r.route_id],
                r.verification_strength,
                -r.estimated_wall_time_s,
            ),
            reverse=True,
        )
        selected = ranked[0]

        ordered_candidates = sorted(
            routes,
            key=lambda r: (scores[r.route_id], r.verification_strength),
            reverse=True,
        )
        return PredictivePlan(
            goal=goal,
            selected_route=selected,
            candidate_routes=ordered_candidates,
            ranked_scores=scores,
            dead_end_routes=dead_list,
            pivot_history=[],
            auto_pivot_threshold=self.auto_pivot_after_failures,
        )

    def pivot_on_failure(
        self,
        plan: PredictivePlan,
        failed_route_id: str,
        reason: str,
        failure_count: int,
    ) -> PredictivePlan:
        """Auto-pivot to the next fastest verified route when failures reach threshold."""
        threshold = max(1, int(plan.auto_pivot_threshold or self.auto_pivot_after_failures))
        dead_routes = list(plan.dead_end_routes)
        pivot_history = list(plan.pivot_history)

        if failure_count < threshold:
            pivot_history.append(
                {
                    "timestamp_utc": utc_now_iso(),
                    "route_id": failed_route_id,
                    "failure_count": failure_count,
                    "pivoted": False,
                    "reason": reason,
                }
            )
            return PredictivePlan(
                goal=plan.goal,
                selected_route=plan.selected_route,
                candidate_routes=list(plan.candidate_routes),
                ranked_scores=dict(plan.ranked_scores),
                dead_end_routes=dead_routes,
                pivot_history=pivot_history,
                auto_pivot_threshold=threshold,
                created_at_utc=plan.created_at_utc,
            )

        if failed_route_id not in dead_routes:
            dead_routes.append(failed_route_id)
        dead_set = set(dead_routes)

        updated_scores = {
            route.route_id: score_route(route, dead_ends=dead_set)
            for route in plan.candidate_routes
        }
        viable = [
            route
            for route in plan.candidate_routes
            if route.route_id not in dead_set and route.strategy not in dead_set
        ]

        if viable:
            next_route = sorted(
                viable,
                key=lambda r: (
                    updated_scores[r.route_id],
                    r.verification_strength,
                    -r.estimated_wall_time_s,
                ),
                reverse=True,
            )[0]
            all_routes = list(plan.candidate_routes)
        else:
            # Never stall: synthesize a conservative deep-trace recovery route if all were exhausted.
            next_route = CandidateRoute(
                route_id=f"route-recovery-{len(dead_routes)}",
                name="Autonomous Recovery Deep Trace",
                strategy="autonomous_recovery_trace",
                estimated_wall_time_s=30.0,
                parallel_factor=1.0,
                verification_strength=0.99,
                required_domains=["recovery"],
                risk_level="low",
                metadata={"recovered_from": list(dead_routes)},
            )
            all_routes = list(plan.candidate_routes) + [next_route]
            updated_scores[next_route.route_id] = score_route(next_route)

        pivot_history.append(
            {
                "timestamp_utc": utc_now_iso(),
                "from_route_id": failed_route_id,
                "to_route_id": next_route.route_id,
                "failure_count": failure_count,
                "pivoted": True,
                "reason": reason,
            }
        )

        ordered_candidates = sorted(
            all_routes,
            key=lambda r: (updated_scores.get(r.route_id, -1.0), r.verification_strength),
            reverse=True,
        )
        return PredictivePlan(
            goal=plan.goal,
            selected_route=next_route,
            candidate_routes=ordered_candidates,
            ranked_scores=updated_scores,
            dead_end_routes=dead_routes,
            pivot_history=pivot_history,
            auto_pivot_threshold=threshold,
            created_at_utc=plan.created_at_utc,
        )
