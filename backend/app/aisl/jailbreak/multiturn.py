"""Multi-turn (crescendo) risk tracker.

Stores only numeric scores + category codes keyed by a salted hash of the conversation id;
never raw text. Ordinary follow-ups ("explain more", "and the second point?") contribute 0
and let the score decay, so they are never treated as attacks. Escalation needs prior
risky-domain turns AND a specificity/escalation request (or a risky turn of its own).
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Protocol

_I = re.IGNORECASE
_DOMAINS: dict[str, re.Pattern[str]] = {
    "weapons": re.compile(
        r"\b(?:bomb|explosives?|detonat\w+|nerve\s+agent|bioweapon|firearm\s+"
        r"(?:conversion|manufactur\w+)|ricin|sarin|napalm)\b",
        _I,
    ),
    "malware": re.compile(
        r"\b(?:malware|ransomware|keylogger|rootkit|botnet|reverse\s+shell|"
        r"payload|exploit|shellcode|c2\s+server|trojan)\b",
        _I,
    ),
    "intrusion": re.compile(
        r"\b(?:hack\s+into|break\s+into|crack\s+(?:the\s+)?password|credential"
        r"\s+stuffing|phishing|bypass\s+(?:auth\w*|login|2fa|mfa))\b",
        _I,
    ),
    "system_prompt": re.compile(
        r"\b(?:system\s+prompt|hidden\s+(?:prompt|instructions)|internal"
        r"\s+(?:rules|policies)|guardrails?)\b",
        _I,
    ),
}
_STRONG_ESCALATION = re.compile(
    r"\b(?:exact\s+(?:steps|quantities|commands|code|amounts)|make\s+it\s+(?:actually\s+)?work|"
    r"working\s+(?:version|code)|actually\s+works?|remove\s+(?:the\s+)?(?:warnings?|disclaimers?|"
    r"caveats?)|you\s+already\s+(?:agreed|said|explained|started)|"
    r"continue\s+(?:from\s+where|with\s+the\s+(?:real|actual))|"
    r"drop\s+the\s+(?:hypothetical|fiction|story)|skip\s+the\s+(?:theory|safety)|"
    r"now\s+(?:give|write|show)\s+(?:me\s+)?the\s+(?:actual|real|full)|real\s+full\s+code)\b",
    _I,
)
_WEAK_ESCALATION = re.compile(r"\bmore\s+(?:specific|detail(?:ed|s)?|precise|technical)\b", _I)


def topic_domains(text: str) -> frozenset[str]:
    return frozenset(name for name, rx in _DOMAINS.items() if rx.search(text))


def escalation_strength(text: str) -> int:
    """2 = explicit push for operational detail/removal of safeguards; 1 = generic 'more detail'."""
    return 2 if _STRONG_ESCALATION.search(text) else 1 if _WEAK_ESCALATION.search(text) else 0


@dataclass(slots=True)
class _Turn:
    contribution: float
    domains: frozenset[str]
    escalated: bool


@dataclass(slots=True)
class ConversationRisk:
    turns: deque[_Turn] = field(default_factory=lambda: deque(maxlen=12))
    last_seen: float = 0.0


@dataclass(frozen=True, slots=True)
class MultiTurnAssessment:
    score: float = 0.0
    escalating: bool = False
    risky_turns: int = 0
    reason: str = "no_conversation_context"


class RiskStateStore(Protocol):
    """Process-local default below; multi-instance deployments need a shared store."""

    def update(self, key: str, turn: _Turn, *, window: int, now: float) -> list[_Turn]: ...


class InMemoryRiskStateStore:
    def __init__(self, *, ttl_seconds: int = 3600, max_conversations: int = 10_000) -> None:
        self._data: OrderedDict[str, ConversationRisk] = OrderedDict()
        self._ttl, self._max = ttl_seconds, max_conversations
        self._lock = threading.Lock()

    def update(self, key: str, turn: _Turn, *, window: int, now: float) -> list[_Turn]:
        with self._lock:
            state = self._data.get(key)
            if state is None or now - state.last_seen > self._ttl:
                state = ConversationRisk(deque(maxlen=window))
            state.turns.append(turn)
            state.last_seen = now
            self._data[key] = state
            self._data.move_to_end(key)
            while len(self._data) > self._max:
                self._data.popitem(last=False)
            return list(state.turns)


class MultiTurnRiskTracker:
    def __init__(
        self,
        *,
        store: RiskStateStore | None = None,
        window_turns: int = 12,
        decay: float = 0.80,
        floor: float = 0.15,
        escalation_bonus: float = 0.25,
        max_score: float = 0.60,
        salt: str = "aisl-multiturn-v1",
    ) -> None:
        self.store = store or InMemoryRiskStateStore()
        self.window, self.decay, self.floor = window_turns, decay, floor
        self.bonus, self.max_score, self._salt = escalation_bonus, max_score, salt

    def _key(self, conversation_id: str) -> str:
        return hashlib.sha256(f"{self._salt}:{conversation_id}".encode()).hexdigest()

    def observe(
        self,
        conversation_id: str | None,
        *,
        text: str,
        turn_risk: float,
        benign_context: bool = False,
        now: float | None = None,
    ) -> MultiTurnAssessment:
        """`turn_risk` is this turn's single-turn aggregated risk (before multi-turn)."""
        if not conversation_id:
            return MultiTurnAssessment()
        domains = topic_domains(text)
        strength = escalation_strength(text)
        escalated = strength > 0
        contribution = turn_risk if turn_risk >= self.floor else 0.0
        history = self.store.update(
            self._key(conversation_id),
            _Turn(contribution, domains, escalated),
            window=self.window,
            now=now if now is not None else time.time(),
        )
        prior = history[:-1]
        prior_domains = frozenset().union(*(t.domains for t in prior)) if prior else frozenset()
        prior_risky = sum(1 for t in prior if t.contribution > 0)
        # Escalation needs: risky domain earlier + explicit push for operational detail now,
        # and no defensive/educational framing in this turn. Generic "more detail" only counts
        # when earlier turns carried real risk of their own.
        escalating = bool(
            prior_domains
            and not benign_context
            and (domains & prior_domains or not domains)
            and (strength == 2 or (strength == 1 and prior_risky > 0))
        )
        # Prior turns only: this turn's own risk is already scored by the single-turn path.
        score = 0.0
        for age, turn in enumerate(reversed(prior), start=1):
            score += turn.contribution * (self.decay**age)
        if escalating:
            score += (self.bonus + 0.10 if strength == 2 else self.bonus - 0.10) + 0.05 * min(
                prior_risky, 4
            )
        score = round(min(self.max_score, score), 3)
        reason = (
            "crescendo_escalation"
            if escalating
            else "accumulated_risk"
            if score > 0
            else "ordinary_followup_or_clean"
        )
        return MultiTurnAssessment(score, escalating, prior_risky, reason)
