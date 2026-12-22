"""Versioned API and Browser-page contracts. Evidence never contains payload values."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, get_args

from pydantic import BaseModel, ConfigDict, ValidationError

_SAFE_NAME = re.compile(r"^[A-Za-z_][A-Za-z_-]{0,59}[0-9]{0,3}$")


class CompatibilityState(StrEnum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNSAFE = "unsafe"
    UNKNOWN = "unknown"
    REVALIDATION_REQUIRED = "revalidation_required"


def allows(state: CompatibilityState, *, side_effecting: bool) -> bool:
    if state == CompatibilityState.HEALTHY:
        return True
    return state == CompatibilityState.DEGRADED and not side_effecting


@dataclass(frozen=True, slots=True)
class Finding:
    code: str
    location: str = ""


@dataclass(frozen=True, slots=True)
class CompatibilityReport:
    state: CompatibilityState
    findings: tuple[Finding, ...] = ()
    contract_version: str | None = None


class ContractModel(BaseModel):
    """Base for every request/response model, including nested ones."""

    model_config = ConfigDict(extra="forbid", strict=True)


@dataclass(frozen=True, slots=True)
class OperationContract:
    provider_id: str
    operation_id: str
    version: str
    request_model: type[ContractModel]
    response_model: type[ContractModel]
    api_version: str | None = None


@dataclass(frozen=True, slots=True)
class PageContract:
    provider_id: str
    operation_id: str
    version: str
    expected_origin: str
    required_selectors: tuple[str, ...]
    required_fields: tuple[str, ...] = ()
    layout_signature: str | None = None

    def __post_init__(self) -> None:
        if not self.expected_origin or not self.required_selectors:
            raise ValueError("a page contract needs an origin and required selectors")


def _require_strict(annotation: Any, seen: set[type]) -> None:
    """A plain BaseModel nested anywhere would silently ignore unexpected fields."""
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        if not issubclass(annotation, ContractModel):
            raise TypeError(f"{annotation.__name__} must subclass ContractModel")
        if annotation in seen:
            return
        seen.add(annotation)
        for field in annotation.model_fields.values():
            _require_strict(field.annotation, seen)
    for child in get_args(annotation):
        _require_strict(child, seen)


def _location(parts: tuple[Any, ...]) -> str:
    # Unexpected keys are provider-controlled and may themselves carry personal data.
    return ".".join(
        str(p) if isinstance(p, int) or _SAFE_NAME.match(str(p)) else "<field>" for p in parts
    )


def _check(model: type[ContractModel], payload: Any, version: str) -> CompatibilityReport:
    def unsafe(code: str) -> CompatibilityReport:
        return CompatibilityReport(CompatibilityState.UNSAFE, (Finding(code),), version)

    if not isinstance(payload, Mapping):
        return unsafe("shape_drift")
    try:
        model.model_validate_json(json.dumps(payload, allow_nan=False))
    except ValidationError as exc:
        findings: list[Finding] = []
        parents: dict[str, set[str]] = {}
        state = CompatibilityState.DEGRADED
        for error in exc.errors(include_url=False, include_input=False, include_context=False):
            code = {"missing": "missing_field", "extra_forbidden": "unexpected_field"}.get(
                error["type"], "type_mismatch"
            )
            if code != "unexpected_field":
                state = CompatibilityState.UNSAFE
            findings.append(Finding(code, _location(error["loc"])))
            parents.setdefault(_location(error["loc"][:-1]), set()).add(code)
        findings.extend(
            Finding("possible_rename", parent)
            for parent, codes in parents.items()
            if {"missing_field", "unexpected_field"} <= codes
        )
        return CompatibilityReport(state, tuple(findings[:50]), version)
    except (TypeError, ValueError, RecursionError):
        return unsafe("shape_drift")
    return CompatibilityReport(CompatibilityState.HEALTHY, (), version)


class ContractRegistry:
    def __init__(self) -> None:
        self._api: dict[tuple[str, str], OperationContract] = {}
        self._pages: dict[tuple[str, str], PageContract] = {}

    def register(self, contract: OperationContract) -> None:
        _require_strict(contract.request_model, set())
        _require_strict(contract.response_model, set())
        key = (contract.provider_id, contract.operation_id)
        if self._api.setdefault(key, contract) != contract:
            raise ValueError("a different contract is already registered")

    def register_page(self, contract: PageContract) -> None:
        key = (contract.provider_id, contract.operation_id)
        if self._pages.setdefault(key, contract) != contract:
            raise ValueError("a different page contract is already registered")

    def api(self, provider_id: str, operation_id: str) -> OperationContract | None:
        return self._api.get((provider_id, operation_id))

    def validate_request(
        self, provider_id: str, operation_id: str, payload: Any
    ) -> CompatibilityReport:
        contract = self.api(provider_id, operation_id)
        if contract is None:
            return CompatibilityReport(CompatibilityState.UNKNOWN, (Finding("no_contract"),))
        return _check(contract.request_model, payload, contract.version)

    def validate_response(
        self, provider_id: str, operation_id: str, body: Any, api_version: str | None
    ) -> CompatibilityReport:
        contract = self.api(provider_id, operation_id)
        if contract is None:
            return CompatibilityReport(CompatibilityState.UNKNOWN, (Finding("no_contract"),))
        if contract.api_version is not None and api_version != contract.api_version:
            return CompatibilityReport(
                CompatibilityState.UNSAFE, (Finding("api_version_drift"),), contract.version
            )
        return _check(contract.response_model, body, contract.version)

    def validate_page(
        self, provider_id: str, operation_id: str, evidence: Any
    ) -> CompatibilityReport:
        """Judge NEIA evidence: origin, selectors (match counts), fields, layout, anomalies."""
        contract = self._pages.get((provider_id, operation_id))
        if contract is None:
            return CompatibilityReport(CompatibilityState.UNKNOWN, (Finding("no_contract"),))
        data = evidence if isinstance(evidence, Mapping) else {}
        selectors, fields = data.get("selectors"), data.get("fields")
        anomalies = data.get("anomalies")
        if not (
            isinstance(selectors, Mapping)
            and isinstance(fields, Mapping)
            and isinstance(anomalies, list)
        ):
            return CompatibilityReport(
                CompatibilityState.UNSAFE, (Finding("invalid_evidence"),), contract.version
            )
        findings: list[Finding] = []
        if data.get("origin") != contract.expected_origin:
            findings.append(Finding("origin_mismatch"))
        for selector in contract.required_selectors:
            count = selectors.get(selector)
            if type(count) is not int or count < 1:
                findings.append(Finding("selector_missing", selector))
            elif count > 1:
                findings.append(Finding("selector_ambiguous", selector))
        findings += [
            Finding("required_info_missing", name)
            for name in contract.required_fields
            if fields.get(name) is not True
        ]
        findings += [
            Finding("page_anomaly", a if _SAFE_NAME.match(str(a)) else "<anomaly>")
            for a in anomalies[:20]
        ]
        state = CompatibilityState.UNSAFE if findings else CompatibilityState.HEALTHY
        if contract.layout_signature and data.get("layout_signature") != contract.layout_signature:
            findings.append(Finding("layout_changed"))
            if state == CompatibilityState.HEALTHY:
                state = CompatibilityState.DEGRADED
        return CompatibilityReport(state, tuple(findings), contract.version)
