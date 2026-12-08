"""Elastic Swarm Orchestrator (1-100), WorkerAdapters, and Immediate Resource Reaper."""

from __future__ import annotations

from muse_re.swarm.adapters import (
    AntigravityWorkflowAdapter,
    DeterministicMockAdapter,
    LocalAsyncSubprocessAdapter,
    ProviderAPIAdapter,
    WorkerAdapter,
)
from muse_re.swarm.pool import AsyncSwarmPool
from muse_re.swarm.reaper import ResourceReaper, read_process_rss_kb
from muse_re.swarm.supervisor import SwarmRunResult, SwarmSupervisor, WaveCoordinator

__all__ = [
    "AntigravityWorkflowAdapter",
    "AsyncSwarmPool",
    "DeterministicMockAdapter",
    "LocalAsyncSubprocessAdapter",
    "ProviderAPIAdapter",
    "ResourceReaper",
    "SwarmRunResult",
    "SwarmSupervisor",
    "WaveCoordinator",
    "WorkerAdapter",
    "read_process_rss_kb",
]
