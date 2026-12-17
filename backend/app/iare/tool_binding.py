"""Task-association check before AISL ``ToolGateway.execute``.

Tool identity, argument schema, permissions, risk and AASF authorization are validated by
the gateway and AASF. This only answers: does this LLM-proposed call belong to this task?
"""

from __future__ import annotations

from collections.abc import Mapping

from app.cctde.contracts import CRITICAL_FIELDS
from app.iare.contracts import PreparedTask, TaskStatus


def binding_violation(
    task: PreparedTask, *, owner_user_id: str, action: str, arguments: Mapping[str, object]
) -> str | None:
    if task.owner_user_id != owner_user_id:
        return "wrong_owner"
    if task.status not in (TaskStatus.READY_FOR_HANDOFF, TaskStatus.SUBMITTED):
        return "task_not_ready"
    spec = task.specification
    if spec is None or action not in {s.action for s in spec.subtasks}:
        return "action_not_in_task"
    grounded = {f.name: f.value for f in spec.fields}
    for name, value in arguments.items():
        if name in CRITICAL_FIELDS and grounded.get(name) != str(value):
            return "critical_argument_mismatch"
    return None
