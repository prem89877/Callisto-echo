"""AISL-owned deterministic security-rule evaluation (not an authorization PDP).

The evaluator may only add restrictions. Its cache stores AISL rule results, never AASF
authorization decisions. Policy definitions are versioned TOML shipped with the code.
"""

from __future__ import annotations

import hashlib
import json
import time
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from app.aisl.types import RESTRICTED_TAINT, AISLInspectionResult, AISLOutcome

DEFAULT_POLICY = Path(__file__).with_name("policies") / "prompt6_security_rules_v1.toml"


@dataclass(frozen=True, slots=True)
class SecurityRuleInput:
    inspection: AISLInspectionResult
    user_id: str
    resource_id: str
    action: str
    sensitivity: str = "UNKNOWN"
    threat_categories: tuple[str, ...] = ()
    tool_risk: str = "LOW"


@dataclass(frozen=True, slots=True)
class SecurityRuleResult:
    outcome: AISLOutcome
    policy_version: str
    finding_ids: tuple[str, ...]
    recommended_restrictions: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    reason_codes: tuple[str, ...]
    taint_summary: tuple[str, ...]
    risk_signal: str
    evaluated_at_epoch: float
    cache_expires_at_epoch: float

    @property
    def restrictive(self) -> bool:
        return self.outcome is not AISLOutcome.ALLOW

    def to_signal(self) -> AISLSecuritySignal:
        return AISLSecuritySignal(
            findings=self.finding_ids,
            taint_summary=self.taint_summary,
            risk_signal=self.risk_signal,
            recommended_restrictions=self.recommended_restrictions,
            evidence_refs=self.evidence_refs,
        )


@dataclass(frozen=True, slots=True)
class AISLSecuritySignal:
    """Versioned AISL→AASF security-only envelope; never a permission grant."""

    findings: tuple[str, ...]
    taint_summary: tuple[str, ...]
    risk_signal: str
    recommended_restrictions: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    contract_version: str = "aisl-security-signal-v1"


@dataclass(frozen=True, slots=True)
class _CacheEntry:
    expires_at: float
    result: SecurityRuleResult


class SecurityRuleEvaluator:
    """Evaluates only AISL security policy. It cannot grant user/platform permissions."""

    def __init__(
        self,
        *,
        policy_path: Path | str = DEFAULT_POLICY,
        cache_ttl_seconds: float = 15.0,
        max_cache_entries: int = 4096,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not 0 < cache_ttl_seconds <= 60:
            raise ValueError("AISL security cache TTL must be >0 and <=60 seconds")
        if not 1 <= max_cache_entries <= 10000:
            raise ValueError("AISL security cache capacity must be between 1 and 10000")
        self._clock = clock
        self._ttl = cache_ttl_seconds
        self._max_cache_entries = max_cache_entries
        self._cache: dict[str, _CacheEntry] = {}
        raw = tomllib.loads(Path(policy_path).read_text(encoding="utf-8"))
        version = raw.get("policy_version")
        if not isinstance(version, str) or not version:
            raise ValueError("AISL policy_version is required")
        self.policy_version = version
        self._thresholds = raw.get("thresholds", {})
        self._restrictions = raw.get("restrictions", {})

    def evaluate(self, item: SecurityRuleInput, *, use_cache: bool = True) -> SecurityRuleResult:
        if not all(isinstance(v, str) and v for v in (item.user_id, item.resource_id, item.action)):
            raise ValueError("security evaluation requires user, resource and action context")
        key = self._cache_key(item)
        now = self._clock()
        if use_cache:
            entry = self._cache.get(key)
            if entry and entry.expires_at > now:
                return entry.result
            if entry:
                self._cache.pop(key, None)

        inspection = item.inspection
        finding_ids = tuple(f.finding_id for f in inspection.findings)
        categories = set(item.threat_categories) | {f.category for f in inspection.findings}
        taint_restricted = any(label in RESTRICTED_TAINT for label in inspection.taint.labels)
        restrictions: set[str] = set()
        reasons: set[str] = set()
        outcome = inspection.outcome

        if outcome in {AISLOutcome.BLOCK, AISLOutcome.QUARANTINE, AISLOutcome.UNKNOWN}:
            reasons.add(f"inspection_{outcome.value.lower()}")
            restrictions.add("deny_execution")
        if any(f.severity in {"high", "critical", "unknown"} for f in inspection.findings):
            outcome = AISLOutcome.QUARANTINE
            restrictions.add("deny_execution")
            reasons.add("high_severity_finding")
        if categories & set(self._thresholds.get("blocking_categories", [])):
            outcome = AISLOutcome.BLOCK
            restrictions.add("deny_execution")
            reasons.add("blocking_threat_category")
        if taint_restricted:
            restrictions.update(
                self._restrictions.get("untrusted_taint", ["no_privileged_actions"])
            )
            if outcome is AISLOutcome.ALLOW:
                outcome = AISLOutcome.ALLOW_WITH_RESTRICTIONS
            reasons.add("untrusted_taint")
        sensitivity = item.sensitivity.upper()
        if sensitivity in set(self._thresholds.get("restricted_sensitivity", [])):
            restrictions.update(
                self._restrictions.get("sensitive_data", ["require_aasf_sensitive_scope"])
            )
            if outcome is AISLOutcome.ALLOW:
                outcome = AISLOutcome.ALLOW_WITH_RESTRICTIONS
            reasons.add("sensitive_data_classification")
        risk = item.tool_risk.upper()
        if risk not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            outcome = AISLOutcome.UNKNOWN
            restrictions.add("deny_execution")
            reasons.add("unknown_tool_risk")
        elif risk in {"HIGH", "CRITICAL"}:
            restrictions.update(
                self._restrictions.get("high_risk_tool", ["require_aasf_fresh_authorization"])
            )
            if outcome is AISLOutcome.ALLOW:
                outcome = AISLOutcome.ALLOW_WITH_RESTRICTIONS
            reasons.add("high_risk_tool")
        if outcome in {AISLOutcome.REQUIRE_APPROVAL, AISLOutcome.REQUIRE_CLARIFICATION}:
            restrictions.add("require_aasf_decision")
        if outcome in {AISLOutcome.QUARANTINE, AISLOutcome.BLOCK, AISLOutcome.UNKNOWN}:
            restrictions.add("deny_execution")

        # Evidence references are opaque IDs only; never include raw content or parameter values.
        evidence_refs = tuple(dict.fromkeys((*finding_ids, *inspection.taint.source_ids)))
        result = SecurityRuleResult(
            outcome=outcome,
            policy_version=self.policy_version,
            finding_ids=finding_ids,
            recommended_restrictions=tuple(sorted(restrictions)),
            evidence_refs=evidence_refs,
            reason_codes=tuple(sorted(reasons)),
            taint_summary=tuple(sorted(label.value for label in inspection.taint.labels)),
            risk_signal=risk,
            evaluated_at_epoch=now,
            cache_expires_at_epoch=now + self._ttl,
        )
        if use_cache:
            # Bound memory under high-cardinality input; expired entries are pruned first.
            for expired_key in [k for k, value in self._cache.items() if value.expires_at <= now]:
                self._cache.pop(expired_key, None)
            if key not in self._cache and len(self._cache) >= self._max_cache_entries:
                oldest_key = min(self._cache, key=lambda k: self._cache[k].expires_at)
                self._cache.pop(oldest_key, None)
            self._cache[key] = _CacheEntry(now + self._ttl, result)
        return result

    def invalidate(self) -> None:
        self._cache.clear()

    def _cache_key(self, item: SecurityRuleInput) -> str:
        inspection = item.inspection
        payload = {
            "policy": self.policy_version,
            "user": item.user_id,
            "resource": item.resource_id,
            "action": item.action,
            "sensitivity": item.sensitivity,
            "threats": sorted(item.threat_categories),
            "risk": item.tool_risk,
            "outcome": inspection.outcome.value,
            "findings": sorted((f.finding_id, f.category, f.severity) for f in inspection.findings),
            "taint": sorted(label.value for label in inspection.taint.labels),
            "sources": sorted(inspection.taint.source_ids),
            "provenance_hash": inspection.provenance.content_sha256,
            "provenance_source": inspection.provenance.source_id,
            "provenance_trust": inspection.provenance.trust_status,
            "instruction_authority": inspection.provenance.instruction_authority,
            "source_kind": inspection.provenance.source_kind,
        }
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(encoded.encode()).hexdigest()
