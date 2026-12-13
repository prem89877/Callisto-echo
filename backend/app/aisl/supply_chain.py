"""AISL model and AI dependency supply-chain security.

AISL validates model security; CIMS remains the provider/credential/routing registry and
AASF alone authorizes use. Hosted API weights are not represented as independently verified.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Protocol


class ModelHosting(StrEnum):
    HOSTED_API = "HOSTED_API"
    SELF_HOSTED_ARTIFACT = "SELF_HOSTED_ARTIFACT"


class ModelValidationStatus(StrEnum):
    NOT_VALIDATED = "NOT_VALIDATED"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"
    VALIDATED = "VALIDATED"
    REJECTED = "REJECTED"
    SUSPENDED = "SUSPENDED"


class SupplyChainEvent(StrEnum):
    MODEL_VERSION_CHANGED = "MODEL_VERSION_CHANGED"
    CONFIGURATION_CHANGED = "CONFIGURATION_CHANGED"
    ARTIFACT_DIGEST_CHANGED = "ARTIFACT_DIGEST_CHANGED"
    DEPENDENCY_VULNERABILITY = "DEPENDENCY_VULNERABILITY"
    PROVIDER_TERMS_CHANGED = "PROVIDER_TERMS_CHANGED"
    PROVIDER_RISK_CHANGED = "PROVIDER_RISK_CHANGED"
    MODEL_METADATA_CHANGED = "MODEL_METADATA_CHANGED"
    SUPPLY_CHAIN_INCIDENT = "SUPPLY_CHAIN_INCIDENT"


@dataclass(frozen=True, slots=True)
class DependencyFinding:
    package: str
    installed_version: str
    vulnerability_id: str
    severity: str
    fixed_version: str | None = None


class DependencyScanner(Protocol):
    def scan(self, manifest: dict[str, str]) -> list[DependencyFinding]: ...


def _package_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


class AdvisoryDatabaseScanner:
    """Offline dependency scanner over a supplied, version-controlled advisory feed."""

    def __init__(self, advisories: tuple[dict[str, str], ...]) -> None:
        self._advisories = tuple(dict(item) for item in advisories)

    def scan(self, manifest: dict[str, str]) -> list[DependencyFinding]:
        findings: list[DependencyFinding] = []
        for package, installed in manifest.items():
            if not isinstance(package, str) or not isinstance(installed, str):
                raise ValueError("dependency manifest must map package names to version strings")
            for advisory in self._advisories:
                if (
                    _package_name(advisory.get("package", "")) == _package_name(package)
                    and advisory.get("affected_version") == installed
                ):
                    findings.append(
                        DependencyFinding(
                            package,
                            installed,
                            advisory.get("id", "UNKNOWN"),
                            advisory.get("severity", "UNKNOWN"),
                            advisory.get("fixed_version"),
                        )
                    )
        return findings


@dataclass(frozen=True, slots=True)
class ClassifierEvaluation:
    model_id: str
    model_version: str
    licence: str
    evaluation_dataset: str
    accuracy: float
    false_positive_rate: float
    false_negative_rate: float
    latency_ms_p95: float
    resource_usage: dict[str, float]
    evaluated_at: datetime
    update_history: tuple[dict[str, str], ...] = ()

    def validate(self) -> None:
        if not self.model_id.strip() or not self.model_version.strip() or not self.licence.strip():
            raise ValueError("classifier identity and licence are required")
        if not self.evaluation_dataset.strip():
            raise ValueError("classifier evaluation dataset is required")
        import math

        for name in ("accuracy", "false_positive_rate", "false_negative_rate"):
            value = getattr(self, name)
            if not math.isfinite(value) or not 0 <= value <= 1:
                raise ValueError(f"{name} must be finite and between 0 and 1")
        if not math.isfinite(self.latency_ms_p95) or self.latency_ms_p95 < 0:
            raise ValueError("latency must be finite and non-negative")
        if not self.resource_usage:
            raise ValueError("resource usage evidence is required")
        if any(not math.isfinite(v) or v < 0 for v in self.resource_usage.values()):
            raise ValueError("resource usage must be finite and non-negative")


@dataclass(frozen=True, slots=True)
class ModelSecurityRecord:
    provider_ref: str  # CIMS identifier; AISL does not own provider records or credentials.
    model_id: str
    model_version: str
    capabilities: tuple[str, ...]
    deployment_location: str
    data_processing_terms: str
    security_configuration: dict[str, Any]
    context_limit: int
    supports_tool_calling: bool
    hosting: ModelHosting
    validation_status: ModelValidationStatus = ModelValidationStatus.NOT_VALIDATED
    approved_use_case_recommendations: tuple[str, ...] = ()
    evaluation_results: dict[str, Any] = field(default_factory=dict)
    last_validation_at: datetime | None = None
    artifact_sha256: str | None = None
    configuration_sha256: str | None = None
    dependency_findings: tuple[DependencyFinding, ...] = ()
    provider_risk: str = "UNKNOWN"

    def __post_init__(self) -> None:
        for name in (
            "provider_ref",
            "model_id",
            "model_version",
            "deployment_location",
            "data_processing_terms",
        ):
            if not getattr(self, name).strip():
                raise ValueError(f"{name} is required")
        if self.context_limit <= 0:
            raise ValueError("context_limit must be positive")
        if self.hosting is ModelHosting.SELF_HOSTED_ARTIFACT and not self.artifact_sha256:
            raise ValueError("self-hosted artifacts require a recorded SHA-256 digest")
        if self.artifact_sha256 is not None and not re.fullmatch(
            r"[0-9a-fA-F]{64}", self.artifact_sha256
        ):
            raise ValueError("artifact_sha256 must be a 64-character hexadecimal SHA-256 digest")
        if self.hosting is ModelHosting.HOSTED_API and self.artifact_sha256:
            raise ValueError(
                "hosted API model weights cannot be asserted as locally verified artifacts"
            )

    @staticmethod
    def config_digest(config: dict[str, Any]) -> str:
        return hashlib.sha256(
            json.dumps(config, sort_keys=True, separators=(",", ":"), default=str).encode()
        ).hexdigest()

    def configuration_intact(self) -> bool:
        return bool(self.configuration_sha256) and self.configuration_sha256 == self.config_digest(
            self.security_configuration
        )


@dataclass(frozen=True, slots=True)
class SupplyChainReview:
    event: SupplyChainEvent
    provider_ref: str
    model_id: str
    previous_value: str | None
    observed_value: str | None
    detected_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    severity: str = "HIGH"
    requires_regression: bool = True
    status: str = "OPEN"


class ModelSecurityRegistry:
    """Security metadata keyed by CIMS provider reference + model identity only."""

    def __init__(self) -> None:
        self._records: dict[tuple[str, str], ModelSecurityRecord] = {}
        self._reviews: list[SupplyChainReview] = []
        self._classifiers: dict[tuple[str, str], ClassifierEvaluation] = {}

    def register(self, record: ModelSecurityRecord) -> ModelSecurityRecord:
        """Register declared metadata; caller-supplied VALIDATED status is never trusted."""
        key = (record.provider_ref, record.model_id)
        old = self._records.get(key)
        if old is None:
            record = _replace_record(
                record,
                validation_status=ModelValidationStatus.NOT_VALIDATED,
                last_validation_at=None,
            )
        if old:
            # Preserve only previously earned validation state; never trust status supplied by
            # CIMS/callers.
            # Scan findings and evaluations change only through validate().
            record = _replace_record(
                record,
                validation_status=old.validation_status,
                last_validation_at=old.last_validation_at,
                dependency_findings=old.dependency_findings,
                evaluation_results=old.evaluation_results,
            )
        if old and old.model_version != record.model_version:
            self._reviews.append(
                SupplyChainReview(
                    SupplyChainEvent.MODEL_VERSION_CHANGED,
                    record.provider_ref,
                    record.model_id,
                    old.model_version,
                    record.model_version,
                )
            )
            record = _replace_record(
                record,
                validation_status=ModelValidationStatus.REVIEW_REQUIRED,
                last_validation_at=None,
            )
        if old and old.security_configuration != record.security_configuration:
            self._reviews.append(
                SupplyChainReview(
                    SupplyChainEvent.CONFIGURATION_CHANGED,
                    record.provider_ref,
                    record.model_id,
                    old.configuration_sha256,
                    record.config_digest(record.security_configuration),
                )
            )
            record = _replace_record(
                record,
                validation_status=ModelValidationStatus.REVIEW_REQUIRED,
                last_validation_at=None,
            )
        if old and old.artifact_sha256 != record.artifact_sha256:
            self._reviews.append(
                SupplyChainReview(
                    SupplyChainEvent.ARTIFACT_DIGEST_CHANGED,
                    record.provider_ref,
                    record.model_id,
                    old.artifact_sha256,
                    record.artifact_sha256,
                )
            )
            record = _replace_record(
                record,
                validation_status=ModelValidationStatus.REVIEW_REQUIRED,
                last_validation_at=None,
            )
        if old and old.data_processing_terms != record.data_processing_terms:
            self._reviews.append(
                SupplyChainReview(
                    SupplyChainEvent.PROVIDER_TERMS_CHANGED,
                    record.provider_ref,
                    record.model_id,
                    old.data_processing_terms,
                    record.data_processing_terms,
                )
            )
            record = _replace_record(
                record,
                validation_status=ModelValidationStatus.REVIEW_REQUIRED,
                last_validation_at=None,
            )
        if old and old.provider_risk != record.provider_risk:
            self._reviews.append(
                SupplyChainReview(
                    SupplyChainEvent.PROVIDER_RISK_CHANGED,
                    record.provider_ref,
                    record.model_id,
                    old.provider_risk,
                    record.provider_risk,
                )
            )
            record = _replace_record(
                record,
                validation_status=ModelValidationStatus.REVIEW_REQUIRED,
                last_validation_at=None,
            )
        if old and any(
            getattr(old, field_name) != getattr(record, field_name)
            for field_name in (
                "capabilities",
                "deployment_location",
                "context_limit",
                "supports_tool_calling",
                "hosting",
                "approved_use_case_recommendations",
            )
        ):
            self._reviews.append(
                SupplyChainReview(
                    SupplyChainEvent.MODEL_METADATA_CHANGED,
                    record.provider_ref,
                    record.model_id,
                    "previous_metadata",
                    "updated_metadata",
                )
            )
            record = _replace_record(
                record,
                validation_status=ModelValidationStatus.REVIEW_REQUIRED,
                last_validation_at=None,
            )
        if not record.configuration_sha256:
            record = _replace_record(
                record, configuration_sha256=record.config_digest(record.security_configuration)
            )
        if old and old.validation_status is ModelValidationStatus.SUSPENDED:
            record = _replace_record(record, validation_status=ModelValidationStatus.SUSPENDED)
        self._records[key] = record
        return record

    def get(self, provider_ref: str, model_id: str) -> ModelSecurityRecord | None:
        return self._records.get((provider_ref, model_id))

    def list_reviews(self) -> tuple[SupplyChainReview, ...]:
        return tuple(self._reviews)

    def validate(
        self,
        provider_ref: str,
        model_id: str,
        *,
        artifact_bytes: bytes | None = None,
        dependency_findings: tuple[DependencyFinding, ...] | None = None,
        evaluation_results: dict[str, Any] | None = None,
        provider_risk: str | None = None,
        regression_passed: bool = False,
        validated_at: datetime | None = None,
    ) -> ModelSecurityRecord:
        key = (provider_ref, model_id)
        record = self._records.get(key)
        if not record:
            raise KeyError("model is not registered")
        if record.validation_status is ModelValidationStatus.SUSPENDED:
            raise PermissionError(
                "model is suspended; lift_suspension is required before validation"
            )
        if not record.configuration_intact():
            status = ModelValidationStatus.REJECTED
        elif record.hosting is ModelHosting.SELF_HOSTED_ARTIFACT:
            if (
                artifact_bytes is None
                or hashlib.sha256(artifact_bytes).hexdigest() != record.artifact_sha256
            ):
                status = ModelValidationStatus.REJECTED
            else:
                status = ModelValidationStatus.VALIDATED
        else:
            # Hosted provider weights are opaque; validate contract/config/risk, not weights.
            status = ModelValidationStatus.VALIDATED
        effective_risk = (provider_risk or record.provider_risk or "UNKNOWN").upper()
        if effective_risk not in {"LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"}:
            raise ValueError("provider_risk must be LOW, MEDIUM, HIGH, CRITICAL, or UNKNOWN")
        effective_findings = (
            record.dependency_findings if dependency_findings is None else dependency_findings
        )
        if (
            status is not ModelValidationStatus.REJECTED
            and not regression_passed
            and record.validation_status
            in {ModelValidationStatus.REVIEW_REQUIRED, ModelValidationStatus.REJECTED}
        ):
            status = record.validation_status
        if effective_findings and any(
            f.severity.upper() not in {"INFO", "LOW", "MEDIUM", "MODERATE"}
            for f in effective_findings
        ):
            status = ModelValidationStatus.REJECTED
            self._reviews.append(
                SupplyChainReview(
                    SupplyChainEvent.DEPENDENCY_VULNERABILITY,
                    provider_ref,
                    model_id,
                    None,
                    ",".join(f.vulnerability_id for f in effective_findings),
                )
            )
        # Risk findings are applied after dependency findings so they cannot downgrade REJECTED.
        if (
            effective_risk in {"CRITICAL", "HIGH", "UNKNOWN"}
            and status is not ModelValidationStatus.REJECTED
        ):
            status = ModelValidationStatus.REVIEW_REQUIRED
            if effective_risk != record.provider_risk:
                self._reviews.append(
                    SupplyChainReview(
                        SupplyChainEvent.PROVIDER_RISK_CHANGED,
                        provider_ref,
                        model_id,
                        record.provider_risk,
                        effective_risk,
                    )
                )
        updated = _replace_record(
            record,
            validation_status=status,
            last_validation_at=validated_at or datetime.now(UTC),
            dependency_findings=effective_findings,
            evaluation_results=record.evaluation_results
            if evaluation_results is None
            else evaluation_results,
            provider_risk=effective_risk,
        )
        self._records[key] = updated
        return updated

    def suspend(self, provider_ref: str, model_id: str, *, reason: str) -> ModelSecurityRecord:
        """Fail-closed supply-chain incident response; this is not an AASF authorization action."""
        current = self.get(provider_ref, model_id)
        if current is None:
            raise KeyError("model is not registered")
        if not reason.strip():
            raise ValueError("incident reason is required")
        updated = _replace_record(
            current, validation_status=ModelValidationStatus.SUSPENDED, last_validation_at=None
        )
        self._records[(provider_ref, model_id)] = updated
        self._reviews.append(
            SupplyChainReview(
                SupplyChainEvent.SUPPLY_CHAIN_INCIDENT,
                provider_ref,
                model_id,
                current.validation_status.value,
                reason[:2000],
                severity="CRITICAL",
            )
        )
        return updated

    def lift_suspension(
        self, provider_ref: str, model_id: str, *, reviewer_id: str, reason: str
    ) -> ModelSecurityRecord:
        """Return a suspended model to review (never straight to VALIDATED)."""
        current = self.get(provider_ref, model_id)
        if current is None or current.validation_status is not ModelValidationStatus.SUSPENDED:
            raise ValueError("model is not suspended")
        if not reviewer_id.strip() or not reason.strip():
            raise ValueError("reviewer and reason are required")
        updated = _replace_record(current, validation_status=ModelValidationStatus.REVIEW_REQUIRED)
        self._records[(provider_ref, model_id)] = updated
        self._reviews.append(
            SupplyChainReview(
                SupplyChainEvent.SUPPLY_CHAIN_INCIDENT,
                provider_ref,
                model_id,
                "SUSPENDED",
                f"lifted_by={reviewer_id}: {reason}"[:2000],
            )
        )
        return updated

    def observe_provider_change(
        self,
        provider_ref: str,
        model_id: str,
        *,
        model_version: str | None = None,
        terms: str | None = None,
        provider_risk: str | None = None,
    ) -> ModelSecurityRecord:
        """CIMS change-notification adapter entry point; changed metadata is forced into review."""
        current = self.get(provider_ref, model_id)
        if current is None:
            raise KeyError("model is not registered")
        changed = _replace_record(
            current,
            model_version=current.model_version if model_version is None else model_version,
            data_processing_terms=current.data_processing_terms if terms is None else terms,
            provider_risk=current.provider_risk if provider_risk is None else provider_risk,
        )
        return self.register(changed)

    def classifier_evaluation(self, evaluation: ClassifierEvaluation) -> ClassifierEvaluation:
        evaluation.validate()
        key = (evaluation.model_id, evaluation.model_version)
        previous = self._classifiers.get(key)
        if previous is not None and previous != evaluation:
            raise ValueError("classifier version evidence is immutable; use a new version")
        if (
            previous is None
            and not evaluation.update_history
            and any(model == evaluation.model_id for model, _ in self._classifiers)
        ):
            raise ValueError("classifier update requires update history")
        self._classifiers[key] = evaluation
        return evaluation

    def security_allowlist(self) -> frozenset[tuple[str, str, str]]:
        """Security-validated tuples only; this is not an AASF permission list."""
        return frozenset(
            (r.provider_ref, r.model_id, r.model_version)
            for r in self._records.values()
            if r.validation_status is ModelValidationStatus.VALIDATED and r.configuration_intact()
        )

    def require_security_validation(
        self, provider_ref: str, model_id: str, model_version: str
    ) -> ModelSecurityRecord:
        record = self.get(provider_ref, model_id)
        if (
            not record
            or record.model_version != model_version
            or (provider_ref, model_id, model_version) not in self.security_allowlist()
        ):
            raise PermissionError(
                "model is not security-validated; AASF must independently authorize use"
            )
        return record


def _replace_record(record: ModelSecurityRecord, **changes: Any) -> ModelSecurityRecord:
    values = {**asdict(record), **changes}
    # asdict preserves enum values for StrEnum but converts nested fields; normalize host/status.
    values["hosting"] = ModelHosting(values["hosting"])
    values["validation_status"] = ModelValidationStatus(values["validation_status"])
    values["capabilities"] = tuple(values["capabilities"])
    values["approved_use_case_recommendations"] = tuple(values["approved_use_case_recommendations"])
    values["dependency_findings"] = tuple(
        DependencyFinding(**x) if isinstance(x, dict) else x for x in values["dependency_findings"]
    )
    return ModelSecurityRecord(**values)


def model_security_recommendation(record: ModelSecurityRecord) -> str:
    """Recommendation only; never an authorization decision."""
    if (
        record.validation_status is not ModelValidationStatus.VALIDATED
        or not record.configuration_intact()
    ):
        return "DO_NOT_RECOMMEND"
    if record.provider_risk.upper() in {"HIGH", "CRITICAL", "UNKNOWN"}:
        return "REVIEW_REQUIRED"
    return "SECURITY_VALIDATED_RECOMMENDATION"


class SQLAlchemyModelSecurityStore:
    """Persistence adapter for AISL metadata; provider_ref is a foreign identifier, not a CIMS copy."""  # noqa: E501

    def __init__(self, session: Any) -> None:
        self.session = session

    async def save(self, record: ModelSecurityRecord, *, record_id: str) -> None:
        from sqlalchemy import select

        from app.db.models.aisl_supply_chain import AislModelSecurityRecord as Row

        row = await self.session.scalar(
            select(Row).where(
                Row.provider_ref == record.provider_ref, Row.model_id == record.model_id
            )
        )
        values = dict(
            record_id=record_id,
            provider_ref=record.provider_ref,
            model_id=record.model_id,
            model_version=record.model_version,
            hosting_type=record.hosting.value,
            capabilities=list(record.capabilities),
            deployment_location=record.deployment_location,
            data_processing_terms=record.data_processing_terms,
            security_configuration=record.security_configuration,
            configuration_sha256=record.configuration_sha256
            or record.config_digest(record.security_configuration),
            context_limit=record.context_limit,
            supports_tool_calling=record.supports_tool_calling,
            validation_status=record.validation_status.value,
            approved_use_case_recommendations=list(record.approved_use_case_recommendations),
            evaluation_results=record.evaluation_results,
            artifact_sha256=record.artifact_sha256,
            dependency_findings=[asdict(x) for x in record.dependency_findings],
            provider_risk=record.provider_risk,
            last_validation_at=record.last_validation_at,
        )
        if row is None:
            self.session.add(Row(**values))
        else:
            for key, value in values.items():
                if key != "record_id":
                    setattr(row, key, value)
        await self.session.flush()

    async def save_review(self, review: SupplyChainReview, *, review_id: str) -> None:
        from app.db.models.aisl_supply_chain import AislSupplyChainReview

        self.session.add(
            AislSupplyChainReview(
                review_id=review_id,
                provider_ref=review.provider_ref,
                model_id=review.model_id,
                event=review.event.value,
                previous_value=review.previous_value,
                observed_value=review.observed_value,
                severity=review.severity,
                status=review.status,
                requires_regression=review.requires_regression,
                detected_at=review.detected_at,
            )
        )
        await self.session.flush()

    async def save_classifier_evaluation(
        self, evaluation: ClassifierEvaluation, *, evaluation_id: str
    ) -> None:
        evaluation.validate()
        from app.db.models.aisl_supply_chain import AislClassifierEvaluation

        self.session.add(
            AislClassifierEvaluation(
                evaluation_id=evaluation_id,
                model_id=evaluation.model_id,
                model_version=evaluation.model_version,
                licence=evaluation.licence,
                evaluation_dataset=evaluation.evaluation_dataset,
                accuracy=evaluation.accuracy,
                false_positive_rate=evaluation.false_positive_rate,
                false_negative_rate=evaluation.false_negative_rate,
                latency_ms_p95=evaluation.latency_ms_p95,
                resource_usage=evaluation.resource_usage,
                update_history=list(evaluation.update_history),
                evaluated_at=evaluation.evaluated_at,
            )
        )
        await self.session.flush()


def validate_fallback_model(
    registry: ModelSecurityRegistry, *, provider_ref: str, model_id: str, model_version: str
) -> ModelSecurityRecord:
    """Fallbacks must pass the same security validation; AASF still authorizes each invocation."""
    return registry.require_security_validation(provider_ref, model_id, model_version)
