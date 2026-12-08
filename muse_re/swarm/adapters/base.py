"""WorkerAdapter protocol for `muse-re` elastic swarm execution."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from muse_re.core.schemas import SwarmTask, WorkerHandle, WorkerResult


@runtime_checkable
class WorkerAdapter(Protocol):
    """Protocol implemented by all swarm execution backends."""

    async def execute_task(self, task: SwarmTask, handle: WorkerHandle) -> WorkerResult:
        """Execute one sharded `SwarmTask` while registering resources on `handle`."""
        ...
