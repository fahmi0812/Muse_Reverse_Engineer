"""Swarm WorkerAdapters for `muse-re`."""

from __future__ import annotations

from muse_re.swarm.adapters.antigravity import AntigravityWorkflowAdapter
from muse_re.swarm.adapters.base import WorkerAdapter
from muse_re.swarm.adapters.local_async import LocalAsyncSubprocessAdapter
from muse_re.swarm.adapters.mock_adapter import DeterministicMockAdapter
from muse_re.swarm.adapters.provider_api import ProviderAPIAdapter

__all__ = [
    "AntigravityWorkflowAdapter",
    "DeterministicMockAdapter",
    "LocalAsyncSubprocessAdapter",
    "ProviderAPIAdapter",
    "WorkerAdapter",
]
