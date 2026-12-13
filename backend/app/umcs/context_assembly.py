"""Context assembly orchestrator.

Coordinates retrieval of:
- current user command (always preserved),
- system/application instructions (trusted, preserved),
- TOME task information (opaque, passed in by caller),
- WORE execution state (opaque, passed in by caller),
- long-term memories (from UMCS lifecycle, relevance-scoped),
- short-term conversation context (from UMCS lifecycle, conversation-scoped),
- temporary instructions,
- security/authorization outcomes,

into a token-budgeted, prioritized structure for LLM consumption.

Ownership:
- UMCS: retrieval, prioritization, token budgeting, deduplication.
- TOME/WORE: task/execution state (passed in as opaque dicts).
- CIMS: provider routing and the actual LLM call.
- AISL: sensitivity / trust classification (already applied by lifecycle).

Critical instructions and task state are NEVER silently truncated. If they
do not fit the budget, the assembly reports `overflow=True` and lists the
affected sections in `truncated_sections` so the caller can decide how to
proceed (e.g. escalate, split the request, or refuse).
"""

from __future__ import annotations

import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from app.umcs.lifecycle import (
    assemble_context as _lifecycle_assemble_context,
)
from app.umcs.model_context_config import get_model_config
from app.umcs.repository import compute_content_sha256
from app.umcs.token_budget import (
    AssemblyMetrics,
    allocate_items_by_budget,
    build_budget,
    estimate_tokens,
)

logger = logging.getLogger("callisto.umcs.context_assembly")

TaskStatusResolver = Callable[[str | None, str | None], Awaitable[tuple[str | None, str | None]]]


@dataclass
class ContextAssemblyInput:
    """Inputs to the context assembly pipeline."""

    user_command: str
    conversation_ref: str
    system_instructions: list[str] = field(default_factory=list)
    temporary_instructions: list[str] = field(default_factory=list)
    tome_task_info: dict[str, Any] | None = None
    wore_execution_state: dict[str, Any] | None = None
    security_decisions: list[dict[str, Any]] = field(default_factory=list)
    model_id: str | None = None
    budget_tokens: int | None = None
    reserved_system_tokens: int | None = None
    reserved_user_tokens: int | None = None
    limit: int = 50


@dataclass
class ContextAssemblyOutput:
    """Structured, budgeted context ready for CIMS/LLM consumption."""

    user_command: str
    system_instructions: list[str]
    temporary_instructions: list[str]
    task_dependencies: dict[str, Any] | None
    execution_state: dict[str, Any] | None
    long_term_memories: list[dict[str, Any]]
    short_term_context: list[dict[str, Any]]
    security_decisions: list[dict[str, Any]]
    metrics: dict[str, Any]
    overflow: bool
    truncated_sections: list[str]
    model_id: str
    model_verified: bool


# Priority tiers (lower number == higher priority, kept first).
# Critical tiers are never silently dropped — overflow is reported instead.
_PRIORITY_SYSTEM_INSTRUCTIONS = 10  # critical: never silently drop
_PRIORITY_USER_COMMAND = 20  # critical: never silently drop
_PRIORITY_TASK_DEPENDENCIES = 30  # critical: never silently drop
_PRIORITY_EXECUTION_STATE = 40  # critical: never silently drop
_PRIORITY_SECURITY_DECISIONS = 50  # important: drop only on overflow
_PRIORITY_TEMPORARY_INSTRUCTIONS = 60  # normal: drop on overflow
_PRIORITY_LONG_TERM_MEMORIES = 70  # normal: drop on overflow
_PRIORITY_SHORT_TERM_CONTEXT = 80  # lowest: drop on overflow

_SENSITIVE_FIELDS = frozenset(
    {"vault_record_id", "sensitivity", "key_reference", "vault_object_ref"}
)


def _serialize_json_safe(value: Any) -> str:
    """Deterministic JSON serialization for token estimation."""
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    except (TypeError, ValueError):
        return str(value)


def _drop_sensitive_fields(item: dict[str, Any]) -> dict[str, Any]:
    """Strip fields that must never reach the LLM context."""
    return {k: v for k, v in item.items() if k not in _SENSITIVE_FIELDS}


def _dedup_digest(item: dict[str, Any]) -> str | None:
    """Digest used only to deduplicate items; it is never added to the returned item.

    Long-term memories carry ``content_sha256``. Short-term context rows have no such column,
    so their digest is derived from the (stripped) content with the same algorithm. Without
    this, a short-term row that repeats a long-term memory could never be recognised.
    """
    digest = item.get("content_sha256")
    if isinstance(digest, str) and digest:
        return digest
    content = item.get("content")
    if isinstance(content, str) and content.strip():
        return compute_content_sha256(content.strip())
    return None


async def assemble_full_context(
    session: AsyncSession,
    *,
    owner_user_id: UUID,
    input: ContextAssemblyInput,
    task_status_resolver: TaskStatusResolver | None = None,
    default_budget_tokens: int = 32_000,
    default_reserved_system_tokens: int = 4_000,
    default_reserved_user_tokens: int = 2_000,
    chars_per_token: int = 4,
) -> ContextAssemblyOutput:
    """Run the full context assembly pipeline.

    Steps:
    1. Resolve model config (UNVERIFIED models are flagged, never hidden).
    2. Build token budget from caller override, else the model window.
    3. Retrieve lifecycle context (conversation-scoped, relevance-filtered).
    4. Strip sensitive/vault fields, deduplicate by content_sha256.
    5. Estimate tokens per section.
    6. Allocate budget by priority, preserving critical sections.
    7. Report overflow and truncated sections explicitly.
    """
    if not input.user_command or not input.user_command.strip():
        raise ValueError("user_command is required for context assembly.")
    if not input.conversation_ref or not input.conversation_ref.strip():
        raise ValueError("conversation_ref is required for context assembly.")

    model_config = get_model_config(input.model_id)
    total_tokens = (
        input.budget_tokens or model_config.context_window_tokens or default_budget_tokens
    )
    reserved_system = (
        input.reserved_system_tokens
        if input.reserved_system_tokens is not None
        else default_reserved_system_tokens
    )
    reserved_user = (
        input.reserved_user_tokens
        if input.reserved_user_tokens is not None
        else default_reserved_user_tokens
    )
    budget = build_budget(
        total_tokens=total_tokens,
        reserved_system_tokens=reserved_system,
        reserved_user_tokens=reserved_user,
        chars_per_token=chars_per_token,
    )

    def tok(text: str | None) -> int:
        return estimate_tokens(text, chars_per_token=chars_per_token)

    # --- Retrieve lifecycle context -----------------------------------------
    lifecycle_ctx = await _lifecycle_assemble_context(
        session,
        owner_user_id=owner_user_id,
        conversation_ref=input.conversation_ref,
        limit=input.limit,
        task_status_resolver=task_status_resolver,
    )

    # Sensitive/vault fields are stripped BEFORE costing so metrics reflect
    # exactly what is returned.
    long_term = [_drop_sensitive_fields(m) for m in lifecycle_ctx.get("long_term", [])]
    short_term = [_drop_sensitive_fields(c) for c in lifecycle_ctx.get("short_term", [])]

    # --- Deduplicate long-term + short-term by content_sha256 ---------------
    dropped_count = 0
    seen_hashes: set[str] = set()
    unique_long: list[dict[str, Any]] = []
    for item in long_term:
        h = _dedup_digest(item)
        if h:
            if h in seen_hashes:
                dropped_count += 1
                continue
            seen_hashes.add(h)
        unique_long.append(item)
    unique_short: list[dict[str, Any]] = []
    for item in short_term:
        h = _dedup_digest(item)
        if h:
            if h in seen_hashes:
                dropped_count += 1
                continue
            seen_hashes.add(h)
        unique_short.append(item)

    # --- Critical sections (never silently dropped) -------------------------
    system_cost = sum(tok(s) for s in input.system_instructions)
    user_cost = tok(input.user_command)
    task_cost = tok(_serialize_json_safe(input.tome_task_info)) if input.tome_task_info else 0
    exec_cost = (
        tok(_serialize_json_safe(input.wore_execution_state)) if input.wore_execution_state else 0
    )
    critical_items: list[tuple[int, int, str]] = [
        (_PRIORITY_SYSTEM_INSTRUCTIONS, system_cost, "system_instructions"),
        (_PRIORITY_USER_COMMAND, user_cost, "user_command"),
        (_PRIORITY_TASK_DEPENDENCIES, task_cost, "task_dependencies"),
        (_PRIORITY_EXECUTION_STATE, exec_cost, "execution_state"),
    ]
    critical_items.sort(key=lambda t: t[0])
    critical_total = sum(cost for _, cost, _ in critical_items)
    critical_overflow = critical_total > budget.safe_total

    truncated_sections: list[str] = []
    if critical_overflow:
        # Report (never drop) every non-empty critical section.
        truncated_sections.extend(name for _, cost, name in critical_items if cost > 0)

    remaining = max(0, budget.safe_total - critical_total)

    # --- Non-critical sections, in priority order ---------------------------
    security_costs = [tok(_serialize_json_safe(d)) for d in input.security_decisions]
    temp_costs = [tok(s) for s in input.temporary_instructions]
    long_costs = [tok(_serialize_json_safe(m)) for m in unique_long]
    short_costs = [tok(_serialize_json_safe(c)) for c in unique_short]

    non_critical: list[tuple[int, str, list[Any], list[int]]] = [
        (
            _PRIORITY_SECURITY_DECISIONS,
            "security_decisions",
            list(input.security_decisions),
            security_costs,
        ),
        (
            _PRIORITY_TEMPORARY_INSTRUCTIONS,
            "temporary_instructions",
            list(input.temporary_instructions),
            temp_costs,
        ),
        (_PRIORITY_LONG_TERM_MEMORIES, "long_term_memories", unique_long, long_costs),
        (_PRIORITY_SHORT_TERM_CONTEXT, "short_term_context", unique_short, short_costs),
    ]
    non_critical.sort(key=lambda t: t[0])

    kept: dict[str, list[Any]] = {}
    kept_tokens: dict[str, int] = {}
    for _, name, source, costs in non_critical:
        if not source:
            kept[name] = []
            kept_tokens[name] = 0
            continue
        allocation = allocate_items_by_budget(costs, budget=remaining)
        kept[name] = [source[i] for i in allocation.kept]
        kept_tokens[name] = allocation.kept_tokens
        remaining -= allocation.kept_tokens
        dropped_count += len(allocation.dropped)
        if allocation.overflow:
            truncated_sections.append(name)

    total_used = critical_total + sum(kept_tokens.values())
    overflow = critical_overflow or bool(truncated_sections)

    metrics = AssemblyMetrics(
        model_id=model_config.model_id,
        model_verified=model_config.is_verified,
        budget_total=budget.total,
        budget_available=budget.available_for_context,
        user_command_tokens=user_cost,
        system_instructions_tokens=system_cost,
        temporary_instructions_tokens=kept_tokens["temporary_instructions"],
        task_dependencies_tokens=task_cost,
        execution_state_tokens=exec_cost,
        long_term_tokens=kept_tokens["long_term_memories"],
        short_term_tokens=kept_tokens["short_term_context"],
        security_decisions_tokens=kept_tokens["security_decisions"],
        total_used_tokens=total_used,
        dropped_items_count=dropped_count,
        overflow=overflow,
        truncated_sections=sorted(set(truncated_sections)),
    )

    # Counts and token totals only — never content, vault refs or keys.
    logger.info(
        "UMCS context assembly completed: model=%s verified=%s budget=%d used=%d "
        "overflow=%s dropped=%d",
        metrics.model_id,
        metrics.model_verified,
        metrics.budget_total,
        metrics.total_used_tokens,
        metrics.overflow,
        metrics.dropped_items_count,
    )

    return ContextAssemblyOutput(
        user_command=input.user_command,
        system_instructions=list(input.system_instructions),
        temporary_instructions=kept["temporary_instructions"],
        task_dependencies=input.tome_task_info,
        execution_state=input.wore_execution_state,
        long_term_memories=kept["long_term_memories"],
        short_term_context=kept["short_term_context"],
        security_decisions=kept["security_decisions"],
        metrics=metrics.as_dict(),
        overflow=overflow,
        truncated_sections=metrics.truncated_sections,
        model_id=model_config.model_id,
        model_verified=model_config.is_verified,
    )
