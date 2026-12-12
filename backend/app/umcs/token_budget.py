"""Token-budget estimation and allocation for context assembly.

UMCS does not ship a real tokenizer — tokenization is the provider's
responsibility (exposed through CIMS). This module provides a conservative
character-based estimate used only for budget PLANNING inside the assembly
pipeline. The allocator keeps a safety margin so low-priority content is
dropped rather than overflowing the model's window.

Metrics produced here are logged; no sensitive content is logged.
"""
from __future__ import annotations

from dataclasses import dataclass, field

DEFAULT_CHARS_PER_TOKEN = 4
SAFETY_MARGIN_FRACTION = 0.90  # use at most 90% of the advertised window


@dataclass(frozen=True)
class TokenBudget:
    """Budget split for a single context assembly."""

    total: int
    reserved_system: int
    reserved_user: int
    chars_per_token: int = DEFAULT_CHARS_PER_TOKEN

    @property
    def available_for_context(self) -> int:
        """Tokens available for retrieved memories / history / instructions."""
        return max(0, self.total - self.reserved_system - self.reserved_user)

    @property
    def safe_total(self) -> int:
        """Total after applying the safety margin."""
        return max(0, int(self.total * SAFETY_MARGIN_FRACTION))


def estimate_tokens(text: str | None, *, chars_per_token: int = DEFAULT_CHARS_PER_TOKEN) -> int:
    """Conservative token estimate for `text`. Returns 0 for empty/None."""
    if not text:
        return 0
    if chars_per_token <= 0:
        raise ValueError("chars_per_token must be positive.")
    return (len(text) + chars_per_token - 1) // chars_per_token


def estimate_tokens_bulk(
    items: list[str], *, chars_per_token: int = DEFAULT_CHARS_PER_TOKEN
) -> list[int]:
    """Token estimates for a list of strings, preserving order."""
    return [estimate_tokens(it, chars_per_token=chars_per_token) for it in items]


@dataclass
class BudgetAllocation:
    """Result of applying a TokenBudget to a prioritized item list."""

    kept: list[int]          # indices into the input list, in priority order
    dropped: list[int]       # indices that did not fit
    kept_tokens: int
    dropped_tokens: int
    overflow: bool


def allocate_items_by_budget(
    items_tokens: list[int],
    *,
    budget: int,
) -> BudgetAllocation:
    """Greedily keep items in input order until the budget is exhausted.

    The caller is responsible for pre-sorting items by priority before calling
    this function — the allocator itself is priority-agnostic and preserves
    the input order. This keeps the budgeting logic pure and testable.

    A single item that exceeds the remaining budget is dropped; we never
    split an item mid-way because partial context is more dangerous than no
    context (the LLM would see a truncated instruction/memory).
    """
    if budget < 0:
        raise ValueError("budget must be non-negative.")
    kept: list[int] = []
    dropped: list[int] = []
    spent = 0
    overflow = False
    for idx, cost in enumerate(items_tokens):
        if cost < 0:
            raise ValueError("item token cost must be non-negative.")
        if spent + cost <= budget:
            kept.append(idx)
            spent += cost
        else:
            dropped.append(idx)
            overflow = True
    return BudgetAllocation(
        kept=kept,
        dropped=dropped,
        kept_tokens=spent,
        dropped_tokens=sum(items_tokens[i] for i in dropped),
        overflow=overflow,
    )


def build_budget(
    *,
    total_tokens: int,
    reserved_system_tokens: int,
    reserved_user_tokens: int,
    chars_per_token: int = DEFAULT_CHARS_PER_TOKEN,
) -> TokenBudget:
    """Validate and construct a TokenBudget."""
    if total_tokens <= 0:
        raise ValueError("total_tokens must be positive.")
    if reserved_system_tokens < 0 or reserved_user_tokens < 0:
        raise ValueError("reserved token budgets must be non-negative.")
    if reserved_system_tokens + reserved_user_tokens >= total_tokens:
        raise ValueError(
            "Reserved system + user tokens must leave room for retrieved context."
        )
    return TokenBudget(
        total=total_tokens,
        reserved_system=reserved_system_tokens,
        reserved_user=reserved_user_tokens,
        chars_per_token=chars_per_token,
    )


@dataclass
class AssemblyMetrics:
    """Non-sensitive metrics about a context assembly run."""

    model_id: str
    model_verified: bool
    budget_total: int
    budget_available: int
    user_command_tokens: int
    system_instructions_tokens: int
    temporary_instructions_tokens: int
    task_dependencies_tokens: int
    execution_state_tokens: int
    long_term_tokens: int
    short_term_tokens: int
    security_decisions_tokens: int
    total_used_tokens: int
    dropped_items_count: int
    overflow: bool
    truncated_sections: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {
            "model_id": self.model_id,
            "model_verified": self.model_verified,
            "budget_total": self.budget_total,
            "budget_available": self.budget_available,
            "user_command_tokens": self.user_command_tokens,
            "system_instructions_tokens": self.system_instructions_tokens,
            "temporary_instructions_tokens": self.temporary_instructions_tokens,
            "task_dependencies_tokens": self.task_dependencies_tokens,
            "execution_state_tokens": self.execution_state_tokens,
            "long_term_tokens": self.long_term_tokens,
            "short_term_tokens": self.short_term_tokens,
            "security_decisions_tokens": self.security_decisions_tokens,
            "total_used_tokens": self.total_used_tokens,
            "dropped_items_count": self.dropped_items_count,
            "overflow": self.overflow,
            "truncated_sections": list(self.truncated_sections),
        }
