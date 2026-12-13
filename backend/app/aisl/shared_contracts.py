"""Versioned shared outcomes with explicit compatibility migrations only."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any

CONTRACT_VERSION = "1.0.0"


def scoped_conversation_key(
    conversation_id: str, *, tenant_id: str | None = None, user_id: str | None = None
) -> str:
    """One unambiguous history key: a JSON array, so no separator can be spoofed.

    Risk history must never be shared across tenants or users that reuse a conversation id.
    A missing scope is encoded as ``null`` (never as an empty string that could collide).
    """
    import json

    return json.dumps(
        [tenant_id, user_id, conversation_id], ensure_ascii=True, separators=(",", ":")
    )


SUPPORTED_CONTRACT_VERSIONS = frozenset({"1.0.0"})


class SharedOutcome(StrEnum):
    ALLOW = "ALLOW"
    ALLOW_WITH_RESTRICTIONS = "ALLOW_WITH_RESTRICTIONS"
    REQUIRE_CLARIFICATION = "REQUIRE_CLARIFICATION"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    QUARANTINE = "QUARANTINE"
    BLOCK = "BLOCK"
    UNKNOWN = "UNKNOWN"


_INTERNAL_TO_SHARED = {item.value: item for item in SharedOutcome}


@dataclass(frozen=True, slots=True)
class SharedContractResult:
    contract_version: str
    outcome: SharedOutcome
    restrictive: bool
    is_authorization: bool = False


@dataclass(frozen=True, slots=True)
class ContractMigrationRecord:
    source_version: str
    target_version: str
    mapping: dict[str, str]
    migration_id: str
    recorded_at: datetime

    def validate(self) -> None:
        if not self.source_version or not self.target_version or not self.migration_id:
            raise ValueError("contract migration identity is required")
        if not self.mapping or any(
            v not in {x.value for x in SharedOutcome} for v in self.mapping.values()
        ):
            raise ValueError("migration mappings must explicitly map to known shared outcomes")
        permissive = {SharedOutcome.ALLOW, SharedOutcome.ALLOW_WITH_RESTRICTIONS}
        for source, target in self.mapping.items():
            known = _INTERNAL_TO_SHARED.get(str(source).strip().upper())
            mapped = SharedOutcome(target)
            if known is None:
                # "PERMIT" is the only legacy word that may map to a permissive outcome.
                weakened = mapped in permissive and str(source).strip().upper() != "PERMIT"
            else:
                weakened = most_restrictive_outcome(known, mapped) is not mapped
            if weakened:
                raise ValueError("migration mappings must not weaken an outcome")


class SharedContractRegistry:
    """Explicitly records supported versions and reviewed migrations; no implicit coercion."""

    def __init__(self, supported_versions: frozenset[str] = SUPPORTED_CONTRACT_VERSIONS) -> None:
        self.supported_versions = frozenset(supported_versions)
        self._migrations: dict[tuple[str, str], ContractMigrationRecord] = {}

    def add_migration(self, record: ContractMigrationRecord) -> None:
        record.validate()
        key = (record.source_version, record.target_version)
        if key in self._migrations:
            raise ValueError("contract migration already recorded")
        self._migrations[key] = record

    def migration(self, source_version: str, target_version: str) -> ContractMigrationRecord | None:
        return self._migrations.get((source_version, target_version))


@dataclass(frozen=True, slots=True)
class ContractMigrationResult:
    result: SharedContractResult
    migrated: bool
    migration_id: str | None = None


def normalize_outcome(
    value: Any, *, contract_version: str = CONTRACT_VERSION, high_risk: bool = False
) -> SharedContractResult:
    if contract_version not in SUPPORTED_CONTRACT_VERSIONS:
        return SharedContractResult(contract_version, SharedOutcome.UNKNOWN, True, False)
    outcome = (
        _INTERNAL_TO_SHARED.get(value.strip().upper(), SharedOutcome.UNKNOWN)
        if isinstance(value, str)
        else SharedOutcome.UNKNOWN
    )
    restrictive = outcome in {
        SharedOutcome.QUARANTINE,
        SharedOutcome.BLOCK,
        SharedOutcome.UNKNOWN,
        SharedOutcome.REQUIRE_APPROVAL,
        SharedOutcome.REQUIRE_CLARIFICATION,
    }
    if high_risk and outcome is SharedOutcome.UNKNOWN:
        restrictive = True
    return SharedContractResult(contract_version, outcome, restrictive, False)


def validate_contract(payload: dict[str, Any]) -> SharedContractResult:
    if not isinstance(payload, dict) or set(payload) - {"contract_version", "outcome", "metadata"}:
        return normalize_outcome(None, contract_version="unsupported")
    if "metadata" in payload and not isinstance(payload["metadata"], dict):
        return normalize_outcome(None, contract_version="unsupported")
    version = payload.get("contract_version")
    if not isinstance(version, str):
        return normalize_outcome(None, contract_version="unsupported")
    return normalize_outcome(payload.get("outcome"), contract_version=version)


def migrate_contract_outcome(
    value: Any, *, source_version: str, target_version: str, registry: SharedContractRegistry
) -> ContractMigrationResult:
    """Only explicit, reviewed mappings migrate; unknown values never default to ALLOW."""
    if target_version not in registry.supported_versions:
        return ContractMigrationResult(
            normalize_outcome(None, contract_version=target_version), False
        )
    migration = registry.migration(source_version, target_version)
    if migration is None or not isinstance(value, str):
        return ContractMigrationResult(
            normalize_outcome(None, contract_version=target_version), False
        )
    mapped = migration.mapping.get(value.strip().upper())
    result = normalize_outcome(mapped, contract_version=target_version)
    return ContractMigrationResult(
        result, mapped is not None, migration.migration_id if mapped is not None else None
    )


class SQLAlchemyContractMigrationStore:
    """Persists reviewed contract compatibility mappings; callers must authorize writes upstream."""

    def __init__(self, session: Any) -> None:
        self.session = session

    async def save(self, record: ContractMigrationRecord) -> None:
        record.validate()
        from app.db.models.aisl_policy_management import AislContractMigrationRecord

        self.session.add(
            AislContractMigrationRecord(
                migration_id=record.migration_id,
                source_version=record.source_version,
                target_version=record.target_version,
                mapping=record.mapping,
                recorded_at=record.recorded_at,
            )
        )
        await self.session.flush()


@dataclass(frozen=True, slots=True)
class SecuritySignal:
    """AISL detector signal only; never an authorization decision or permit."""

    outcome: SharedOutcome | str
    source: str
    deterministic_hard_rule: bool = False
    high_risk: bool = False
    reason_code: str = "unspecified"
    contract_version: str = CONTRACT_VERSION

    def __post_init__(self) -> None:
        if not isinstance(self.source, str) or not self.source or len(self.source) > 64:
            raise ValueError("security signal source must contain 1-64 characters")
        if (
            not isinstance(self.reason_code, str)
            or not self.reason_code
            or len(self.reason_code) > 128
        ):
            raise ValueError("security signal reason_code must contain 1-128 characters")


@dataclass(frozen=True, slots=True)
class SecuritySignalAggregate:
    """Most-restrictive AISL result for forwarding to AASF as SECURITY_SIGNAL."""

    contract_version: str
    outcome: SharedOutcome
    sources: tuple[str, ...]
    reason_codes: tuple[str, ...]
    deterministic_hard_rule_present: bool
    is_authorization: bool = False


_RESTRICTION_ORDER = {
    SharedOutcome.ALLOW: 0,
    SharedOutcome.ALLOW_WITH_RESTRICTIONS: 1,
    SharedOutcome.REQUIRE_CLARIFICATION: 2,
    SharedOutcome.REQUIRE_APPROVAL: 3,
    SharedOutcome.QUARANTINE: 4,
    SharedOutcome.BLOCK: 5,
    SharedOutcome.UNKNOWN: 6,
}


def aggregate_security_signals(
    signals: list[SecuritySignal] | tuple[SecuritySignal, ...],
    *,
    high_risk_operation: bool = False,
    contract_version: str = CONTRACT_VERSION,
) -> SecuritySignalAggregate:
    """Combine detector outputs without granting access or relaxing any AASF restriction.

    ML/LLM signals can add restrictions but cannot clear deterministic hard-rule signals.
    Unknown contract versions/values remain UNKNOWN; high-risk UNKNOWN is upgraded to BLOCK.
    """
    if not signals:
        normalized = normalize_outcome(
            SharedOutcome.UNKNOWN.value,
            contract_version=contract_version,
            high_risk=high_risk_operation,
        )
        return SecuritySignalAggregate(
            contract_version, normalized.outcome, (), ("no_security_signals",), False, False
        )
    normalized_items: list[tuple[SecuritySignal, SharedOutcome]] = []
    for signal in signals:
        if not isinstance(signal, SecuritySignal):
            normalized_items.append(
                (
                    SecuritySignal(
                        SharedOutcome.UNKNOWN,
                        "invalid_signal",
                        high_risk=high_risk_operation,
                        reason_code="invalid_signal_type",
                    ),
                    SharedOutcome.UNKNOWN,
                )
            )
            continue
        result = normalize_outcome(
            signal.outcome.value if isinstance(signal.outcome, SharedOutcome) else signal.outcome,
            contract_version=signal.contract_version,
            high_risk=signal.high_risk or high_risk_operation,
        )
        outcome = result.outcome
        if outcome is SharedOutcome.UNKNOWN and (signal.high_risk or high_risk_operation):
            outcome = SharedOutcome.BLOCK
        normalized_items.append((signal, outcome))
    # A signal from an unsupported contract version remains restrictive even if another
    # detector reports ALLOW. Select the strictest normalized result, not the last writer.
    selected = max((outcome for _, outcome in normalized_items), key=_RESTRICTION_ORDER.__getitem__)
    hard_rule = any(
        signal.deterministic_hard_rule and outcome is not SharedOutcome.ALLOW
        for signal, outcome in normalized_items
    )
    return SecuritySignalAggregate(
        contract_version=contract_version,
        outcome=selected,
        sources=tuple(dict.fromkeys(signal.source for signal, _ in normalized_items)),
        reason_codes=tuple(dict.fromkeys(signal.reason_code for signal, _ in normalized_items)),
        deterministic_hard_rule_present=hard_rule,
        is_authorization=False,
    )


def most_restrictive_outcome(*values: Any, high_risk: bool = False) -> SharedOutcome:
    """Return the strictest normalized outcome; a merge can never loosen a result.

    Unknown or unrecognised values stay UNKNOWN (BLOCK when ``high_risk``), never ALLOW.
    """
    normalized: list[SharedOutcome] = []
    for value in values:
        raw = value.value if isinstance(value, SharedOutcome) or hasattr(value, "value") else value
        outcome = normalize_outcome(raw, high_risk=high_risk).outcome
        if outcome is SharedOutcome.UNKNOWN and high_risk:
            outcome = SharedOutcome.BLOCK
        normalized.append(outcome)
    if not normalized:
        return SharedOutcome.BLOCK if high_risk else SharedOutcome.UNKNOWN
    return max(normalized, key=_RESTRICTION_ORDER.__getitem__)
