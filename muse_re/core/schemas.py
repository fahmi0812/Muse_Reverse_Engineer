"""Strict typed dataclasses and schema validators for `muse-re`."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import datetime
import hashlib
from typing import Any, Callable

TAINT_CLEAN = "clean"
TAINT_EXTERNAL = "tainted_external"


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format ending with `Z`."""
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


@dataclass(slots=True)
class FactProof:
    """Verified evidence record backing every non-speculative claim."""

    fact_id: str
    claim: str
    file_path: str = ""
    line_start: int = 0
    line_end: int = 0
    snippet: str = ""
    command: str = ""
    exit_code: int = 0
    stdout_sha256: str = ""
    worker_id: str = ""
    taint_state: str = TAINT_CLEAN
    timestamp_utc: str = field(default_factory=utc_now_iso)

    def snippet_bytes(self) -> int:
        """Return UTF-8 byte length of the snippet."""
        return len(self.snippet.encode("utf-8"))

    def dedup_key(self) -> str:
        """Compute deterministic deduplication key across workers."""
        span = f"{self.file_path}:{self.line_start}-{self.line_end}"
        normalized_claim = " ".join(self.claim.strip().lower().split())
        raw = f"{span}|{normalized_claim}|{self.stdout_sha256}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class SpeculationRejected:
    """Record emitted when a claim lacks valid `FactProof` backing."""

    claim: str
    reason: str
    worker_id: str = ""
    source_file: str = ""
    timestamp_utc: str = field(default_factory=utc_now_iso)
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            raw = f"{self.claim}\0{self.reason}".encode("utf-8")
            self.fingerprint = hashlib.sha256(raw).hexdigest()[:12]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class EvaluationVerdict:
    """Independent evaluator verdict computed without maker chain-of-thought."""

    fact_id: str
    status: str  # "CONFIRMED" | "DISPUTED" | "TAINT_BLOCKED"
    reason: str
    probe_command: str = ""
    probe_exit_code: int = 0
    evaluator_id: str = "independent-eval"
    taint_state: str = TAINT_CLEAN
    timestamp_utc: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        allowed = {"CONFIRMED", "DISPUTED", "TAINT_BLOCKED"}
        if self.status not in allowed:
            raise ValueError(f"Invalid verdict status {self.status!r}; expected {sorted(allowed)}")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class CandidateRoute:
    """A candidate execution strategy evaluated by Deep Predictive Path Planner."""

    route_id: str
    name: str
    strategy: str
    estimated_wall_time_s: float
    parallel_factor: float = 1.0
    verification_strength: float = 1.0
    required_domains: list[str] = field(default_factory=list)
    risk_level: str = "low"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class PredictivePlan:
    """Selected fastest-verified route plus ordered fallback candidates for auto-pivot."""

    goal: str
    selected_route: CandidateRoute
    candidate_routes: list[CandidateRoute]
    ranked_scores: dict[str, float] = field(default_factory=dict)
    dead_end_routes: list[str] = field(default_factory=list)
    pivot_history: list[dict[str, Any]] = field(default_factory=list)
    auto_pivot_threshold: int = 3
    created_at_utc: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "goal": self.goal,
            "selected_route": self.selected_route.to_dict(),
            "candidate_routes": [r.to_dict() for r in self.candidate_routes],
            "ranked_scores": dict(self.ranked_scores),
            "dead_end_routes": list(self.dead_end_routes),
            "pivot_history": list(self.pivot_history),
            "auto_pivot_threshold": self.auto_pivot_threshold,
            "created_at_utc": self.created_at_utc,
        }


@dataclass(slots=True)
class SwarmPlan:
    """Allocated elastic worker plan computed by ComplexityScaler."""

    complexity_score: int
    requested_workers: str | int
    allocated_workers: int
    wave_size: int
    max_concurrent_procs: int
    waves: int
    mode: str
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class SwarmTask:
    """Single shard unit executed by a swarm worker."""

    task_id: str
    goal: str
    shard_index: int = 0
    target_paths: list[str] = field(default_factory=list)
    command: list[str] = field(default_factory=list)
    route_id: str = ""
    taint_state: str = TAINT_CLEAN
    timeout_s: float = 30.0
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class BrowserTabHandle:
    """Tracked browser tab/context handle closed immediately upon worker completion."""

    tab_id: str
    url: str = ""
    context_id: str = ""
    closed: bool = False
    close_callback: Callable[[], None] | None = field(default=None, repr=False)

    def close(self) -> None:
        """Close the underlying browser tab/context idempotently."""
        if self.closed:
            return
        try:
            if self.close_callback is not None:
                self.close_callback()
        finally:
            self.closed = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "tab_id": self.tab_id,
            "url": self.url,
            "context_id": self.context_id,
            "closed": self.closed,
        }


@dataclass(slots=True)
class WorkerHandle:
    """Mutable resource registry attached to one active swarm worker."""

    worker_id: str
    task_id: str
    browser_tabs: list[BrowserTabHandle] = field(default_factory=list)
    subprocesses: list[Any] = field(default_factory=list)
    temp_dirs: list[str] = field(default_factory=list)
    worktrees: list[str] = field(default_factory=list)
    open_handles: list[Any] = field(default_factory=list)
    payload_refs: list[Any] = field(default_factory=list)
    started_at_monotonic: float = 0.0


@dataclass(slots=True)
class ReclaimReport:
    """Immediate Resource Reaper teardown report for a single completed worker."""

    worker_id: str
    tabs_closed: int = 0
    procs_terminated: int = 0
    procs_killed: int = 0
    temp_dirs_removed: int = 0
    worktrees_removed: int = 0
    handles_closed: int = 0
    rss_before_kb: int = 0
    rss_after_kb: int = 0
    rss_delta_kb: int = 0
    reclaim_duration_ms: float = 0.0
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class WorkerResult:
    """Execution output emitted by a worker after immediate resource reclamation."""

    worker_id: str
    task_id: str
    route_id: str = ""
    success: bool = True
    exit_code: int = 0
    facts: list[FactProof] = field(default_factory=list)
    rejected: list[SpeculationRejected] = field(default_factory=list)
    stdout: str = ""
    stderr: str = ""
    taint_state: str = TAINT_CLEAN
    duration_s: float = 0.0
    reclaim_report: ReclaimReport | None = None
    tokens_used: int = 0
    estimated_cost_usd: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "worker_id": self.worker_id,
            "task_id": self.task_id,
            "route_id": self.route_id,
            "success": self.success,
            "exit_code": self.exit_code,
            "facts": [f.to_dict() for f in self.facts],
            "rejected": [r.to_dict() for r in self.rejected],
            "stdout": self.stdout,
            "stderr": self.stderr,
            "taint_state": self.taint_state,
            "duration_s": self.duration_s,
            "reclaim_report": self.reclaim_report.to_dict() if self.reclaim_report else None,
            "tokens_used": self.tokens_used,
            "estimated_cost_usd": self.estimated_cost_usd,
        }


@dataclass(slots=True)
class VerifiedFactLedger:
    """Bounded digest produced by Map-Reduce consensus reducer (<= 8 KB)."""

    wave_id: str
    confirmed_facts: list[FactProof] = field(default_factory=list)
    dedup_count: int = 0
    digest_text: str = ""
    digest_bytes: int = 0
    taint_state: str = TAINT_CLEAN
    created_at_utc: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "wave_id": self.wave_id,
            "confirmed_facts": [f.to_dict() for f in self.confirmed_facts],
            "dedup_count": self.dedup_count,
            "digest_text": self.digest_text,
            "digest_bytes": self.digest_bytes,
            "taint_state": self.taint_state,
            "created_at_utc": self.created_at_utc,
        }


@dataclass(slots=True)
class VerifiedSolution:
    """Final solution backed strictly by CONFIRMED facts, ReproGate, and WitnessGate."""

    solution_id: str
    summary: str
    confirmed_fact_ids: list[str] = field(default_factory=list)
    patch_paths: list[str] = field(default_factory=list)
    repro_passed: bool = False
    repro_exit_code: int = 1
    verify_cmd_sha256: str = ""
    witness_status: str = "STALE"  # "ATTESTED" | "STALE" | "FAILED"
    taint_state: str = TAINT_CLEAN
    created_at_utc: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ReusableBlueprint:
    """Practical, recyclable reverse-engineering blueprint produced by Universal RE."""

    blueprint_id: str
    artifact_type: str
    source_path: str
    title: str
    structure: dict[str, Any] = field(default_factory=dict)
    reusable_components: list[dict[str, Any]] = field(default_factory=list)
    recyclable_templates: list[dict[str, Any]] = field(default_factory=list)
    fact_proofs: list[FactProof] = field(default_factory=list)
    created_at_utc: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "blueprint_id": self.blueprint_id,
            "artifact_type": self.artifact_type,
            "source_path": self.source_path,
            "title": self.title,
            "structure": self.structure,
            "reusable_components": self.reusable_components,
            "recyclable_templates": self.recyclable_templates,
            "fact_proofs": [f.to_dict() for f in self.fact_proofs],
            "created_at_utc": self.created_at_utc,
        }


@dataclass(slots=True)
class MaintenanceReport:
    """Summary of 10h memory slimming and 24h chat session compaction."""

    ran_prune: bool = False
    ran_compact: bool = False
    pruned_l1_entries: int = 0
    pruned_l4_entries: int = 0
    compacted_sessions: int = 0
    active_facts_kept: int = 0
    checked_at_utc: str = field(default_factory=utc_now_iso)
    next_prune_due_utc: str = ""
    next_compact_due_utc: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
