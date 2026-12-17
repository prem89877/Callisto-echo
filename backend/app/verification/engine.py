"""Deterministic verification: collect, filter, age-check, then decide without guessing."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from app.verification.authority import RULES, DomainRule, SourceKind
from app.verification.contracts import (
    EvidenceStore,
    LookupState,
    Observation,
    Outcome,
    SourcePort,
    SourceResponse,
    VerificationRequest,
    VerificationResult,
)

MAX_ATTEMPTS = 2
BREAKER_FAILURES = 3
BREAKER_COOLDOWN = timedelta(seconds=60)
_RECORD_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{2,63}$")


@dataclass(frozen=True, slots=True)
class Decision:
    outcome: Outcome
    status: str | None
    reason: str
    supporting: tuple[Observation, ...] = ()
    contradicting: tuple[Observation, ...] = ()


def decide(rule: DomainRule, fresh: Sequence[Observation], *, consequential: bool) -> Decision:
    ordered = sorted(fresh, key=lambda o: rule.sources[o.source_kind].priority)
    proof = [o for o in ordered if rule.sources[o.source_kind].authoritative]
    base = proof or ordered
    if not base:
        return Decision(Outcome.UNKNOWN, None, "no_evidence")
    if len({o.status for o in base}) > 1:
        return Decision(Outcome.CONFLICT, None, "sources_disagree", contradicting=tuple(ordered))
    status = base[0].status
    if not proof:
        return Decision(Outcome.UNVERIFIED, status, "no_authoritative_source", tuple(ordered))
    newest = max(o.retrieved_at for o in proof)
    against = tuple(
        o
        for o in ordered
        if o.status != status
        # An older notice followed by a legal state change is history, not a contradiction.
        and not ((o.status, status) in rule.transitions and o.as_of <= newest)
    )
    supporting = tuple(o for o in ordered if o.status == status)
    official = any(o.source_kind is not SourceKind.USER_EVIDENCE for o in against)
    if official or (against and consequential):
        return Decision(Outcome.CONFLICT, None, "sources_disagree", supporting, against)
    return Decision(Outcome.VERIFIED, status, "authoritative_evidence", supporting, against)


class VerificationEngine:
    def __init__(
        self,
        sources: Sequence[SourcePort] = (),
        *,
        store: EvidenceStore,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        timeout: float = 10.0,
    ) -> None:
        self._sources = tuple(sources)
        self._store = store
        self._clock = clock
        self._timeout = timeout
        self._failures: dict[str, tuple[int, datetime]] = {}

    async def _query(self, source: SourcePort, request: VerificationRequest) -> SourceResponse:
        count, last = self._failures.get(source.source_id, (0, self._clock()))
        if count >= BREAKER_FAILURES and self._clock() - last < BREAKER_COOLDOWN:
            return SourceResponse(LookupState.UNAVAILABLE)
        for _ in range(MAX_ATTEMPTS):
            try:
                response = await asyncio.wait_for(
                    source.lookup(
                        domain=request.domain,
                        owner_user_id=request.owner_user_id,
                        record_id=request.record_id,
                    ),
                    self._timeout,
                )
            except Exception:  # an outage is never read as "record absent"
                continue
            if response.state is not LookupState.UNAVAILABLE:
                self._failures.pop(source.source_id, None)
                return response
        self._failures[source.source_id] = (count + 1, self._clock())
        return SourceResponse(LookupState.UNAVAILABLE)

    async def verify(
        self, request: VerificationRequest, supplied: Sequence[Observation] = ()
    ) -> VerificationResult:
        """``supplied``: observations already parsed from messages or user documents."""
        rule = RULES[request.domain]
        if not request.owner_user_id or not _RECORD_ID.fullmatch(request.record_id):
            return self._result(
                request, Decision(Outcome.UNKNOWN, None, "invalid_identifier"), findings=()
            )
        findings: list[str] = []
        # Messages and documents cannot claim to be an API, portal or official page.
        collected = [
            o
            for o in supplied
            if o.source_kind in (SourceKind.CONFIRMATION_MESSAGE, SourceKind.USER_EVIDENCE)
        ]
        if len(collected) != len(supplied):
            findings.append("supplied_source_rejected")
        usable = [
            s for s in self._sources if request.domain in s.supports and s.kind in rule.sources
        ]
        responses = await asyncio.gather(*(self._query(s, request) for s in usable))
        unavailable = not_found = False
        for source, response in zip(usable, responses, strict=True):
            if response.state is LookupState.UNAVAILABLE:
                unavailable = True
                findings.append(f"unavailable:{source.source_id}")
            elif response.state is LookupState.NOT_FOUND:
                not_found = True
                findings.append(f"not_found:{source.source_id}")
            elif response.observation and response.observation.source_kind is source.kind:
                collected.append(response.observation)
            else:
                findings.append(f"malformed:{source.source_id}")

        valid: list[Observation] = []
        for o in collected:
            if o.source_kind not in rule.sources:
                findings.append("source_not_applicable")
            elif o.owner_user_id != request.owner_user_id:
                findings.append("ownership_mismatch")
            elif o.record_id.casefold() != request.record_id.casefold():
                findings.append("identifier_mismatch")
            elif any(o.related.get(k) != v for k, v in request.expected_related.items()):
                findings.append("relationship_mismatch")
            elif not o.status or (rule.statuses and o.status not in rule.statuses):
                findings.append("no_usable_status")  # a reference alone proves nothing
            else:
                valid.append(o)

        recorded = True
        if valid:
            try:
                await self._store.append(request.owner_user_id, tuple(valid))
            except Exception:
                recorded = False
                findings.append("evidence_not_recorded")

        now = self._clock()
        limit = rule.consequential_max_age if request.consequential else rule.max_age
        fresh = [o for o in valid if timedelta(0) <= now - o.retrieved_at <= limit]
        stale = tuple(o for o in valid if o not in fresh)
        decision = decide(rule, fresh, consequential=request.consequential)
        if decision.outcome is Outcome.UNKNOWN:
            reason = (
                "stale_evidence"
                if stale
                else "source_unavailable"
                if unavailable
                else "record_not_found"
                if not_found
                else "no_evidence"
            )
            decision = Decision(Outcome.UNKNOWN, None, reason)
        if request.consequential and not recorded:
            decision = Decision(Outcome.UNKNOWN, None, "evidence_not_recorded")
        return self._result(
            request, decision, findings=tuple(findings), stale=stale, unavailable=unavailable
        )

    def _result(
        self,
        request: VerificationRequest,
        decision: Decision,
        *,
        findings: tuple[str, ...],
        stale: tuple[Observation, ...] = (),
        unavailable: bool = False,
    ) -> VerificationResult:
        verified = decision.outcome is Outcome.VERIFIED
        expected = request.expected_status
        return VerificationResult(
            domain=request.domain,
            record_id=request.record_id,
            outcome=decision.outcome,
            status=decision.status,
            reason=decision.reason,
            verified_at=self._clock(),
            matches_expected=decision.status == expected if verified and expected else None,
            supporting=decision.supporting,
            contradicting=decision.contradicting,
            stale=stale,
            findings=findings,
            needs_human=decision.outcome is Outcome.CONFLICT
            or (request.consequential and not verified),
            manual_retry_allowed=unavailable or bool(stale),
        )
