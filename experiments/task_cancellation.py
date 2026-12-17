"""Synthetic cancellation state model; no runtime imports or execution authority.

Each transition is an atomic *model* step, not a process signal, authenticated
request, durable event, or proof of a real remote outcome. Caller supplies
trusted synthetic observations scoped to an exact owner/task/attempt.
"""
from dataclasses import dataclass, replace
import re


@dataclass(frozen=True)
class TaskKey:
    owner: str
    task: str
    attempt: str

    def __post_init__(self):
        if any(not isinstance(v, str) or not v.strip() for v in (self.owner, self.task, self.attempt)):
            raise ValueError('Missing synthetic task identity')


@dataclass(frozen=True)
class Event:
    key: TaskKey
    kind: str
    result_sha256: str | None = None

    def __post_init__(self):
        if not isinstance(self.key, TaskKey) or self.kind not in (
            'claim', 'cancel', 'unknown', 'stop_confirmed', 'result_delivered'
        ):
            raise ValueError('Invalid synthetic event')
        if self.kind == 'result_delivered':
            if not isinstance(self.result_sha256, str) or not re.fullmatch(r'[a-f0-9]{64}', self.result_sha256):
                raise ValueError('Missing exact result identity')
        elif self.result_sha256 is not None:
            raise ValueError('Unexpected result identity')


@dataclass(frozen=True)
class Task:
    key: TaskKey
    execution: str = 'queued'
    cancel_requested: bool = False
    result_sha256: str | None = None

    @property
    def status(self):
        # Delivery is independent of execution success or stop evidence.
        if self.result_sha256 is not None:
            return 'result_delivered'
        if self.execution == 'running' and self.cancel_requested:
            return 'cancel_requested'
        return self.execution

    @property
    def needs_reconciliation(self):
        return self.execution == 'unknown' or (
            self.result_sha256 is not None and self.execution in ('cancelled_before_start', 'stop_confirmed')
        )


def transition(task, event):
    """Reduce one exact observation; duplicate cancellation never emits effects."""
    if event.key != task.key:
        raise ValueError('Task/owner/attempt mismatch')
    kind = event.kind
    if kind == 'result_delivered':
        if task.result_sha256 is not None:
            if event.result_sha256 != task.result_sha256:
                raise ValueError('Conflicting result identity')
            return task
        return replace(task, result_sha256=event.result_sha256)
    if kind == 'cancel':
        if task.result_sha256 is not None or task.cancel_requested:
            return task
        if task.execution == 'queued':
            # In this synthetic atomic model the task is known unclaimed.
            return replace(task, execution='cancelled_before_start', cancel_requested=True)
        return replace(task, cancel_requested=True)
    if kind == 'stop_confirmed':
        if not task.cancel_requested:
            raise ValueError('No matching stop request')
        if task.execution in ('running', 'unknown'):
            return replace(task, execution='stop_confirmed')
        return task
    # Result delivery does not prove execution closure. Preserve later
    # uncertainty independently, unless closure was already established.
    if kind == 'unknown' and task.execution in ('queued', 'running'):
        return replace(task, execution='unknown')
    if task.result_sha256 is not None or task.execution in ('cancelled_before_start', 'stop_confirmed'):
        return task
    if kind == 'claim' and task.execution == 'queued':
        return replace(task, execution='running')
    # A late claim cannot establish the present state after uncertainty.
    return task


def apply(tasks, event):
    """Return a new synthetic ledger; no mutation of other task snapshots."""
    original = tasks[event.key]
    updated = transition(original, event)
    return {**tasks, event.key: updated} if updated is not original else tasks
