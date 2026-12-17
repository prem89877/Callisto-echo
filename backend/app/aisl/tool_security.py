"""AISL tool-call security pipeline. AASF alone authorizes; CIMS owns providers."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import re
import socket
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, ValidationError

from app.aasf.approvals import approval_required
from app.aasf.contracts import (
    AuthorizationDecision,
    AuthorizationRequest,
    DecisionStatus,
    SecuritySignals,
)
from app.aasf.pdp import authorize
from app.aisl.ingress import AISLIngress, AISLSourceKind
from app.aisl.neia_adapter import AISLNEIAAdapter, NEIACapturePort
from app.aisl.output_validation import has_unsafe_url_scheme, sanitize_html_markdown, validate_url
from app.aisl.tool_execution_store import ToolExecutionStore
from app.aisl.types import AISLOutcome


class ToolRisk(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class CredentialRequirement(StrEnum):
    NONE = "NONE"
    CIMS_SCOPED_REFERENCE = "CIMS_SCOPED_REFERENCE"


class StrictArguments(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    tool_id: str
    name: str
    version: str
    description: str
    argument_schema: type[BaseModel]
    allowed_operations: frozenset[str]
    required_permissions: frozenset[str]
    risk: ToolRisk
    cims_provider_ref: str
    credential_requirement: CredentialRequirement = CredentialRequirement.NONE
    timeout_seconds: float = 15.0
    max_calls_per_minute: int = 30
    max_result_bytes: int = 256_000
    allowed_domains: frozenset[str] = frozenset()
    is_browser_tool: bool = False
    path_fields: frozenset[str] = frozenset()
    path_roots: tuple[str, ...] = ()
    semantic_validator: Callable[[dict[str, Any]], bool] | None = None
    business_rule_validator: Callable[[dict[str, Any]], bool] | None = None
    budget_units_per_call: int = 1
    max_budget_units_per_minute: int = 100
    requires_external_state_verification: bool = False

    # Deliberately no credential or secret field.
    def __post_init__(self) -> None:
        if not all(
            (self.tool_id, self.name, self.version, self.description, self.cims_provider_ref)
        ):
            raise ValueError("tool identity, description and CIMS provider reference are required")
        if len(self.tool_id) > 128 or len(self.name) > 128 or len(self.description) > 2000:
            raise ValueError("tool registry metadata exceeds its size limit")
        schema_config = getattr(self.argument_schema, "model_config", {})
        if schema_config.get("extra") != "forbid" or schema_config.get("strict") is not True:
            raise ValueError("tool argument schema must be strict and forbid unexpected fields")
        try:
            self.argument_schema.model_json_schema()
        except Exception as exc:
            raise ValueError("tool argument schema must expose a valid JSON Schema") from exc
        if not re.fullmatch(r"cims:[A-Za-z0-9._:-]{1,128}", self.cims_provider_ref):
            raise ValueError("provider reference must be a CIMS identifier")
        forbidden = {
            "raw_sql",
            "execute_sql",
            "shell",
            "run_command",
            "exec",
            "shell_exec",
            "run_shell",
            "subprocess",
            "bash",
            "cmd",
        }
        if any(operation.lower() in forbidden for operation in self.allowed_operations):
            raise ValueError("raw SQL and shell operations are not supported by the tool gateway")
        if not self.allowed_operations or any(
            not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", operation)
            for operation in self.allowed_operations
        ):
            raise ValueError("tool operations must use canonical lowercase identifiers")
        for domain in self.allowed_domains:
            if not isinstance(domain, str):
                raise ValueError("invalid tool domain allowlist")
            normalized_domain = domain.rstrip(".").lower()
            if (
                not normalized_domain
                or "*" in normalized_domain
                or "/" in normalized_domain
                or ":" in normalized_domain
                or "@" in normalized_domain
            ):
                raise ValueError("invalid tool domain allowlist")
            try:
                normalized_domain.encode("idna")
            except UnicodeError as exc:
                raise ValueError("invalid tool domain allowlist") from exc
        if self.timeout_seconds <= 0 or self.timeout_seconds > 120:
            raise ValueError("tool timeout must be in (0,120]")
        if not 1 <= self.max_calls_per_minute <= 600:
            raise ValueError("invalid tool rate limit")
        if not 256 <= self.max_result_bytes <= 10_000_000:
            raise ValueError("invalid maximum tool result size")
        if (
            self.budget_units_per_call < 1
            or self.max_budget_units_per_minute < self.budget_units_per_call
            or self.max_budget_units_per_minute > 1_000_000
        ):
            raise ValueError("invalid tool budget limits")
        if self.path_fields and not self.path_roots:
            raise ValueError("path fields require one or more approved roots")
        if not self.path_fields.issubset(set(self.argument_schema.model_fields)):
            raise ValueError("path field is not present in the argument schema")

    def public_metadata(self) -> dict[str, Any]:
        """Return the Prompt 5 registry contract; never expose provider credentials."""
        return {
            "tool_id": self.tool_id,
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "json_schema": self.argument_schema.model_json_schema(),
            "allowed_operations": sorted(self.allowed_operations),
            "required_permissions": sorted(self.required_permissions),
            "risk": self.risk.value,
            "cims_provider_ref": self.cims_provider_ref,
            "credential_requirement": self.credential_requirement.value,
            "execution_constraints": {
                "timeout_seconds": self.timeout_seconds,
                "max_calls_per_minute": self.max_calls_per_minute,
                "max_result_bytes": self.max_result_bytes,
                "allowed_domains": sorted(self.allowed_domains),
                "is_browser_tool": self.is_browser_tool,
                "path_fields": sorted(self.path_fields),
                "path_root_count": len(self.path_roots),
                "budget_units_per_call": self.budget_units_per_call,
                "max_budget_units_per_minute": self.max_budget_units_per_minute,
                "requires_external_state_verification": self.requires_external_state_verification,
            },
        }


class ToolRegistry:
    """Security metadata only; CIMS owns integration/provider registration."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolDefinition] = {}

    def register(self, definition: ToolDefinition) -> None:
        if definition.tool_id in self._tools:
            raise ValueError("duplicate tool_id")
        self._tools[definition.tool_id] = definition

    def get(self, tool_id: str) -> ToolDefinition:
        try:
            return self._tools[tool_id]
        except KeyError as exc:
            raise PermissionError("unknown_tool") from exc

    def public_metadata(self, tool_id: str) -> dict[str, Any]:
        return self.get(tool_id).public_metadata()


@dataclass(frozen=True, slots=True)
class RiskSignal:
    permitted_by_aisl: bool
    outcome: str
    signal_ids: tuple[str, ...] = ()
    reason: str = ""


@dataclass(frozen=True, slots=True)
class ToolExecutionResult:
    executed: bool
    result: Any = None
    reason: str = ""
    provenance: tuple[str, ...] = ()
    tainted: bool = True
    taint_metadata: dict[str, Any] = field(default_factory=dict)


class Resolver(Protocol):
    async def resolve(self, host: str) -> list[str]: ...


class ApprovalConsumer(Protocol):
    async def consume(self, *, user_id: str, approval_id: str) -> bool: ...


@dataclass(frozen=True, slots=True)
class ValidatedEgressTarget:
    url: str
    hostname: str
    pinned_addresses: tuple[str, ...]


class SystemResolver:
    async def resolve(self, host: str) -> list[str]:
        loop = asyncio.get_running_loop()
        rows = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        return list(dict.fromkeys(str(row[4][0]) for row in rows))


async def validate_egress_url(
    url: str,
    *,
    allowed_domains: frozenset[str],
    resolver: Resolver | None = None,
) -> ValidatedEgressTarget:
    """Validate every destination at connection time; return IPs that the connector MUST pin."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".").lower()
        port = parts.port
    except ValueError as exc:
        raise PermissionError("invalid_url") from exc
    if (
        parts.scheme.lower() != "https"
        or not host
        or parts.username
        or parts.password
        or any(ord(char) < 32 for char in url)
        or "\\" in url
    ):
        raise PermissionError("https_required")
    if port not in (None, 443):
        raise PermissionError("port_not_allowed")
    try:
        ipaddress.ip_address(host)
        raise PermissionError("ip_literal_not_allowed")
    except ValueError:
        if re.fullmatch(r"[0-9.]+", host):
            raise PermissionError("invalid_numeric_host") from None
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise PermissionError("invalid_hostname") from exc
    normalized_domains = {
        domain.rstrip(".").lower().encode("idna").decode("ascii") for domain in allowed_domains
    }
    if not any(host == domain or host.endswith("." + domain) for domain in normalized_domains):
        raise PermissionError("domain_not_allowlisted")
    resolver = resolver or SystemResolver()
    try:
        addresses = await resolver.resolve(host)
    except Exception as exc:
        raise PermissionError("dns_resolution_failed") from exc
    if not addresses:
        raise PermissionError("dns_empty")
    for address in addresses:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError as exc:
            raise PermissionError("invalid_dns_answer") from exc
        if not ip.is_global:
            raise PermissionError("non_public_dns_answer")
    # The CIMS connector must pin these IPs for the socket, retain TLS SNI=hostname,
    # and invoke this validator again for every redirect. A plain re-resolve is forbidden.
    safe_url = urlunsplit(("https", host, parts.path or "/", parts.query, ""))
    return ValidatedEgressTarget(safe_url, host, tuple(addresses))


class SlidingWindowLimiter:
    """Process-local safety limiter; production multi-worker deployments need shared storage."""

    def __init__(self) -> None:
        self._calls: dict[str, list[float]] = {}

    def allow(self, key: str, limit: int, now: float | None = None, cost: int = 1) -> bool:
        current = time.monotonic() if now is None else now
        recent = [stamp for stamp in self._calls.get(key, []) if current - stamp < 60]
        if cost < 1 or len(recent) + cost > limit:
            self._calls[key] = recent
            return False
        recent.extend([current] * cost)
        self._calls[key] = recent
        return True


class ToolGateway:
    def __init__(
        self,
        *,
        registry: ToolRegistry,
        ingress: AISLIngress,
        executor: Callable[
            [str, str, dict[str, Any], float, dict[str, tuple[str, ...]]], Awaitable[Any]
        ],
        limiter: SlidingWindowLimiter | None = None,
        resolver: Resolver | None = None,
        neia_adapter: AISLNEIAAdapter | None = None,
        neia_capture: NEIACapturePort | None = None,
        state_verifier: Callable[[str, str, dict[str, Any], Any], Awaitable[bool]] | None = None,
        execution_store: ToolExecutionStore | None = None,
        approval_consumer: ApprovalConsumer | None = None,
        production_mode: bool | None = None,
    ) -> None:
        self.registry = registry
        self.ingress = ingress
        self.executor = executor
        self.limiter = limiter or SlidingWindowLimiter()
        self.resolver = resolver
        self.neia_adapter = neia_adapter
        self.neia_capture = neia_capture
        self.state_verifier = state_verifier
        self.execution_store = execution_store
        self.approval_consumer = approval_consumer
        if production_mode is None:
            import os

            production_mode = os.getenv("APP_ENV", "development").strip().lower() in {
                "production",
                "prod",
            }
        self.production_mode = production_mode
        self.budget_limiter = SlidingWindowLimiter()
        self._idempotency: dict[str, str] = {}
        # Atomic within this gateway instance; a shared durable idempotency store is
        # still required when multiple workers/processes serve the same tool.
        self._idempotency_lock = asyncio.Lock()

    async def _release_reservation(
        self, actor_id: str, idempotency_key: str, idem_scope: str
    ) -> None:
        """Free a reservation when execution was refused BEFORE the provider was called."""
        if self.execution_store is not None:
            release = getattr(self.execution_store, "release_idempotency", None)
            if release is not None:
                try:
                    await release(actor_id=actor_id, idempotency_key=idempotency_key)
                except Exception:
                    pass  # fail closed: key stays reserved
            return
        async with self._idempotency_lock:
            self._idempotency.pop(idem_scope, None)

    async def execute(
        self,
        *,
        tool_id: str,
        operation: str,
        arguments: dict[str, Any],
        authorization: AuthorizationRequest | None,
        idempotency_key: str,
        run_id: str,
        step_id: str,
        actor_id: str,
    ) -> ToolExecutionResult:
        # Production must never silently fall back to process-local controls.
        if self.production_mode and self.execution_store is None:
            return ToolExecutionResult(False, reason="shared_execution_store_required")
        if self.production_mode and not getattr(self.executor, "is_cims_executor", False):
            return ToolExecutionResult(False, reason="cims_provider_registry_required")
        # Registry, schema, and semantic validation precede any authorization or execution.
        try:
            definition = self.registry.get(tool_id)
        except PermissionError as exc:
            return ToolExecutionResult(False, reason=str(exc))
        if operation not in definition.allowed_operations:
            return ToolExecutionResult(False, reason="operation_not_allowed")
        metadata_validator = getattr(self.executor, "validate_tool_metadata", None)
        if metadata_validator is not None:
            try:
                cims_metadata_ok = (
                    metadata_validator(
                        provider_ref=definition.cims_provider_ref,
                        operations=definition.allowed_operations,
                        credential_required=(
                            definition.credential_requirement
                            == CredentialRequirement.CIMS_SCOPED_REFERENCE
                        ),
                        allowed_domains=definition.allowed_domains,
                        is_browser_tool=definition.is_browser_tool,
                    )
                    is True
                )
            except Exception:
                cims_metadata_ok = False
            if not cims_metadata_ok:
                return ToolExecutionResult(False, reason="cims_provider_metadata_mismatch")
        if not idempotency_key or len(idempotency_key) > 128:
            return ToolExecutionResult(False, reason="idempotency_key_required")
        try:
            parsed = definition.argument_schema.model_validate(arguments, strict=True)
        except (ValidationError, TypeError):
            return ToolExecutionResult(False, reason="argument_schema_invalid")
        normalized = parsed.model_dump(mode="json")
        for field_name in definition.path_fields:
            raw_path = normalized.get(field_name)
            if not isinstance(raw_path, str) or "\x00" in raw_path:
                return ToolExecutionResult(False, reason="invalid_path_argument")
            try:
                candidate = Path(raw_path).resolve(strict=False)
                roots = [Path(root).resolve(strict=False) for root in definition.path_roots]
            except (OSError, RuntimeError, ValueError):
                return ToolExecutionResult(False, reason="path_canonicalization_failed")
            if not any(candidate == root or root in candidate.parents for root in roots):
                return ToolExecutionResult(False, reason="path_outside_approved_roots")
            normalized[field_name] = str(candidate)
        if definition.semantic_validator:
            try:
                semantic_ok = definition.semantic_validator(normalized) is True
            except Exception:
                semantic_ok = False
            if not semantic_ok:
                return ToolExecutionResult(False, reason="semantic_validation_failed")
        if definition.business_rule_validator:
            try:
                business_ok = definition.business_rule_validator(normalized) is True
            except Exception:
                business_ok = False
            if not business_ok:
                return ToolExecutionResult(False, reason="business_rule_validation_failed")
        if definition.requires_external_state_verification and self.state_verifier is None:
            return ToolExecutionResult(False, reason="external_state_verifier_unavailable")
        # Reject URL schemes and validate every nested URL, not only top-level scalar fields.
        egress_pins: dict[str, tuple[str, ...]] = {}

        async def normalize_nested(value: Any, path: str = "$") -> Any:
            if isinstance(value, dict):
                return {
                    key: await normalize_nested(child, f"{path}.{key}")
                    for key, child in value.items()
                }
            if isinstance(value, list):
                return [
                    await normalize_nested(child, f"{path}[{index}]")
                    for index, child in enumerate(value)
                ]
            if isinstance(value, str):
                if has_unsafe_url_scheme(value):
                    raise PermissionError("unsafe_url_scheme")
                if re.match(r"(?i)^https?://", value):
                    target = await validate_egress_url(
                        value, allowed_domains=definition.allowed_domains, resolver=self.resolver
                    )
                    egress_pins[path] = target.pinned_addresses
                    return target.url
            return value

        try:
            normalized = await normalize_nested(normalized)
        except PermissionError as exc:
            return ToolExecutionResult(False, reason=f"egress_{exc}")
        digest = hashlib.sha256(
            json.dumps(
                {"tool": tool_id, "operation": operation, "arguments": normalized},
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
        idem_scope = f"{actor_id}:{idempotency_key}"
        # Reject obvious shell/SQL injection payloads. Tools needing SQL must use parameterized
        # CIMS operations; raw SQL/shell execution is never exposed by this gateway.
        serialized = json.dumps(normalized, ensure_ascii=False)
        if any(
            token in serialized.lower()
            for token in (
                ";--",
                " union select ",
                "xp_cmdshell",
                "`",
                "$(",
                "| bash",
                "&& rm ",
                "/*",
                "*/",
            )
        ) or re_search_sql_or_command(serialized):
            return ToolExecutionResult(False, reason="unsafe_argument_pattern")
        if egress_pins and not (
            getattr(self.executor, "supports_pinned_egress", False)
            and getattr(self.executor, "supports_redirect_validation", False)
        ):
            return ToolExecutionResult(False, reason="cims_connector_lacks_pinned_egress_contract")
        try:
            inspected = await self.ingress.inspect(
                content=serialized,
                source_id=f"tool:{tool_id}:{run_id}:{step_id}",
                source_kind=AISLSourceKind.INTER_AGENT,
                run_id=run_id,
                step_id=step_id,
                metadata={
                    "source_component": "AISL_TOOL_GATEWAY",
                    "tool_id": tool_id,
                    "operation": operation,
                },
            )
        except Exception:
            return ToolExecutionResult(
                False,
                reason="aisl_tool_call_inspection_unavailable",
                provenance=(f"tool-call:{digest}",),
                tainted=True,
            )
        signal_ids = tuple(f.finding_id for f in inspected.result.findings)
        severity_rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        rank_to_risk = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
        aisl_risk_level = max(
            (rank_to_risk[severity_rank.get(f.severity, 3)] for f in inspected.result.findings),
            key=lambda level: rank_to_risk.index(level),
            default=(
                "HIGH"
                if inspected.result.outcome is AISLOutcome.REQUIRE_APPROVAL
                else "MEDIUM"
                if inspected.result.outcome is AISLOutcome.ALLOW_WITH_RESTRICTIONS
                else None
            ),
        )
        if inspected.result.outcome not in {
            AISLOutcome.ALLOW,
            AISLOutcome.ALLOW_WITH_RESTRICTIONS,
            AISLOutcome.REQUIRE_APPROVAL,
        }:
            return ToolExecutionResult(
                False,
                reason="aisl_risk_signal_blocked",
                provenance=(f"tool-call:{digest}",),
                tainted=True,
            )
        aisl_requires_approval = inspected.result.outcome is AISLOutcome.REQUIRE_APPROVAL
        if authorization is None:
            return ToolExecutionResult(False, reason="aasf_authorization_missing")
        if actor_id != authorization.authenticated_user_id:
            return ToolExecutionResult(False, reason="authorization_actor_mismatch")
        if (
            authorization.action != operation
            or authorization.target != tool_id
            or authorization.wore_run_id != run_id
            or authorization.execution_step_id != step_id
            or authorization.parameters != normalized
            or not definition.required_permissions.issubset(set(authorization.authorization_scope))
        ):
            return ToolExecutionResult(False, reason="authorization_parameters_mismatch")
        # Security signals from AISL are merged into the AASF request; AISL never grants access.
        auth_signals = authorization.security_signals
        merged = SecuritySignals(
            prompt_injection=auth_signals.prompt_injection,
            malicious_content=auth_signals.malicious_content,
            untrusted_content_present=auth_signals.untrusted_content_present,
            signal_ids=tuple(dict.fromkeys((*auth_signals.signal_ids, *signal_ids))),
            threat_categories=auth_signals.threat_categories,
            source_provenance=auth_signals.source_provenance,
            hidden_instruction=auth_signals.hidden_instruction,
            credential_theft_attempt=auth_signals.credential_theft_attempt,
            unauthorized_tool_execution=auth_signals.unauthorized_tool_execution,
            approval_bypass_attempt=auth_signals.approval_bypass_attempt,
            unauthorized_data_transfer=auth_signals.unauthorized_data_transfer,
            malicious_redirect=auth_signals.malicious_redirect,
            unexpected_download=auth_signals.unexpected_download,
            data_classification=auth_signals.data_classification,
            classification_reason=auth_signals.classification_reason,
            classification_policy_version=auth_signals.classification_policy_version,
            taint_labels=auth_signals.taint_labels,
            dlp_findings=auth_signals.dlp_findings,
            aisl_risk_level=aisl_risk_level or auth_signals.aisl_risk_level,
        )
        from dataclasses import replace

        # Tool risk is an AISL signal to AASF, never a permission. High/critical tools
        # force AASF's human-approval path even if the operation name looks low-risk.
        try:
            decision: AuthorizationDecision = authorize(
                replace(
                    authorization,
                    security_signals=merged,
                    required_permissions=tuple(definition.required_permissions),
                    declared_tool_risk=definition.risk.value,
                    approval_required_by_user=(
                        authorization.approval_required_by_user
                        or aisl_requires_approval
                        or definition.risk in {ToolRisk.HIGH, ToolRisk.CRITICAL}
                    ),
                )
            )
        except Exception:
            return ToolExecutionResult(
                False,
                reason="aasf_authorization_unavailable",
                provenance=(f"tool-call:{digest}",),
                tainted=True,
            )
        if decision.status is not DecisionStatus.PERMIT or not decision.allowed:
            return ToolExecutionResult(
                False,
                reason=f"aasf_{decision.status.value.lower()}",
                provenance=(f"tool-call:{digest}",),
                tainted=True,
            )
        if self.execution_store is not None:
            try:
                rate_allowed = await self.execution_store.allow(
                    namespace="rate",
                    key=f"{actor_id}:{tool_id}",
                    limit=definition.max_calls_per_minute,
                )
                budget_allowed = rate_allowed and await self.execution_store.allow(
                    namespace="budget",
                    key=f"{actor_id}:{tool_id}",
                    limit=definition.max_budget_units_per_minute,
                    cost=definition.budget_units_per_call,
                )
            except Exception:
                return ToolExecutionResult(False, reason="shared_rate_budget_store_unavailable")
        else:
            rate_allowed = self.limiter.allow(
                f"{actor_id}:{tool_id}", definition.max_calls_per_minute
            )
            budget_allowed = rate_allowed and self.budget_limiter.allow(
                f"budget:{actor_id}:{tool_id}",
                definition.max_budget_units_per_minute,
                cost=definition.budget_units_per_call,
            )
        if not rate_allowed:
            return ToolExecutionResult(False, reason="rate_limit_exceeded")
        if not budget_allowed:
            return ToolExecutionResult(False, reason="budget_limit_exceeded")
        # Reserve atomically, only after authorization/rate/budget pass so that a denied or
        # throttled call never burns the caller's idempotency key. Production uses a DB unique
        # constraint shared by all workers;
        # process-local state is explicitly limited to tests/development.
        if self.execution_store is not None:
            try:
                reservation = await self.execution_store.reserve_idempotency(
                    actor_id=actor_id, idempotency_key=idempotency_key, payload_hash=digest
                )
            except Exception:
                return ToolExecutionResult(False, reason="shared_idempotency_store_unavailable")
            if reservation != "RESERVED":
                reason = (
                    "idempotency_key_payload_mismatch"
                    if reservation == "PAYLOAD_MISMATCH"
                    else "duplicate_execution"
                )
                return ToolExecutionResult(False, reason=reason)
        else:
            async with self._idempotency_lock:
                if idem_scope in self._idempotency:
                    reason = (
                        "idempotency_key_payload_mismatch"
                        if self._idempotency[idem_scope] != digest
                        else "duplicate_execution"
                    )
                    return ToolExecutionResult(False, reason=reason)
                self._idempotency[idem_scope] = digest
        must_consume_approval = approval_required(
            operation,
            decision.risk.level,
            authorization.approval_required_by_user or aisl_requires_approval,
        )
        if must_consume_approval:
            approval_id = authorization.approval.approval_id
            if not approval_id or self.approval_consumer is None:
                await self._release_reservation(actor_id, idempotency_key, idem_scope)
                return ToolExecutionResult(False, reason="aasf_one_time_approval_consumer_required")
            try:
                consumed = await self.approval_consumer.consume(
                    user_id=authorization.authenticated_user_id or "", approval_id=approval_id
                )
            except Exception:
                consumed = False
            if not consumed:
                await self._release_reservation(actor_id, idempotency_key, idem_scope)
                return ToolExecutionResult(False, reason="aasf_approval_already_used_or_expired")
        try:
            result = await asyncio.wait_for(
                self.executor(
                    definition.cims_provider_ref,
                    operation,
                    normalized,
                    definition.timeout_seconds,
                    egress_pins,
                ),
                timeout=definition.timeout_seconds,
            )
        except TimeoutError:
            return ToolExecutionResult(
                False, reason="tool_timeout", provenance=(f"tool-call:{digest}",), tainted=True
            )
        except Exception:
            return ToolExecutionResult(
                False,
                reason="tool_execution_failed",
                provenance=(f"tool-call:{digest}",),
                tainted=True,
            )
        if definition.requires_external_state_verification:
            try:
                verified = await self.state_verifier(
                    definition.cims_provider_ref, operation, normalized, result
                )  # type: ignore[misc]
            except Exception:
                verified = False
            if not verified:
                return ToolExecutionResult(
                    False,
                    reason="external_state_verification_failed",
                    provenance=(f"tool-call:{digest}",),
                    tainted=True,
                )
        raw_result = json.dumps(result, ensure_ascii=False, default=str)
        if len(raw_result.encode("utf-8")) > definition.max_result_bytes:
            return ToolExecutionResult(
                False,
                reason="tool_result_too_large",
                provenance=(f"tool-call:{digest}",),
                tainted=True,
            )
        # Browser evidence must pass NEIA inspection and compact-IR generation; AISL
        # scans both representations through its adapter. No raw browser output is trusted.
        browser_result: Any = None
        browser_source_id: str | None = None
        result_taint_metadata: dict[str, Any] = {}
        if definition.is_browser_tool:
            if self.neia_adapter is None or self.neia_capture is None:
                return ToolExecutionResult(
                    False,
                    reason="neia_browser_inspection_unavailable",
                    provenance=(f"tool-call:{digest}",),
                    tainted=True,
                )
            # CIMS must return a NEIA source handle tied to the exact browser session/page.
            browser_source_id = result.get("neia_source_id") if isinstance(result, dict) else None
            if not isinstance(browser_source_id, str) or not 1 <= len(browser_source_id) <= 256:
                return ToolExecutionResult(
                    False,
                    reason="neia_source_reference_missing",
                    provenance=(f"tool-call:{digest}",),
                    tainted=True,
                )
            try:
                browser_scan = await self.neia_adapter.inspect_source(
                    self.neia_capture, browser_source_id
                )
            except Exception:
                return ToolExecutionResult(
                    False,
                    reason="neia_browser_inspection_failed",
                    provenance=(f"tool-call:{digest}",),
                    tainted=True,
                )
            if browser_scan.context_segment is None:
                return ToolExecutionResult(
                    False,
                    reason="neia_browser_content_blocked",
                    provenance=(f"tool-call:{digest}",),
                    tainted=True,
                )
            # Return only the inspected compact IR, never the provider's raw browser payload.
            browser_taint = browser_scan.context_segment.taint
            result_taint_metadata = {
                "taint_labels": [label.value for label in browser_taint.labels],
                "taint_source_ids": list(browser_taint.source_ids),
                "taint_transformations": list(browser_taint.transformations),
                "provenance_refs": [browser_source_id],
                "content_sha256": None,
            }
            browser_result = {
                "source_id": browser_source_id,
                "compact_ir": browser_scan.context_segment.text,
                "trust_zone": browser_scan.context_segment.trust_zone,
                "instruction_authority": browser_scan.context_segment.instruction_authority,
                "taint": result_taint_metadata,
                "tainted": True,
            }
        # Non-browser results re-enter the same untrusted AISL ingress before consumption.
        if not definition.is_browser_tool:
            try:
                result_scan = await self.ingress.inspect(
                    content=raw_result,
                    source_id=f"tool-result:{tool_id}:{run_id}:{step_id}",
                    source_kind=AISLSourceKind.API,
                    run_id=run_id,
                    step_id=step_id,
                    metadata={
                        "source_component": "AISL_TOOL_RESULT",
                        "derived_from": digest,
                        "cims_provider_ref": definition.cims_provider_ref,
                    },
                )
            except Exception:
                return ToolExecutionResult(
                    False,
                    reason="tool_result_inspection_unavailable",
                    provenance=(f"tool-call:{digest}", f"tool-result:{tool_id}"),
                    tainted=True,
                )
            if result_scan.result.outcome not in {
                AISLOutcome.ALLOW,
                AISLOutcome.ALLOW_WITH_RESTRICTIONS,
            }:
                return ToolExecutionResult(
                    False,
                    reason="tool_result_security_blocked",
                    provenance=(f"tool-call:{digest}", f"tool-result:{tool_id}"),
                    tainted=True,
                )
            scan_payload = getattr(result_scan, "payload", None)
            if scan_payload is not None:
                result_taint_metadata = scan_payload.to_metadata()
        safe_result = _sanitize_tool_result(
            browser_result if definition.is_browser_tool else result, definition.allowed_domains
        )
        provenance = [f"tool-call:{digest}", f"tool-result:{tool_id}"]
        if browser_source_id:
            provenance.append(f"neia:{browser_source_id}")
        if self.execution_store is not None:
            try:
                await self.execution_store.finish_idempotency(
                    actor_id=actor_id, idempotency_key=idempotency_key, status="COMPLETED"
                )
            except Exception:
                # External execution already happened. Keep the reservation and report a
                # reconciliation error rather than making the idempotency key reusable.
                return ToolExecutionResult(
                    False,
                    reason="idempotency_completion_record_failed",
                    provenance=tuple(provenance),
                    tainted=True,
                )
        return ToolExecutionResult(
            True,
            result=safe_result,
            reason="executed",
            provenance=tuple(provenance),
            tainted=True,
            taint_metadata=result_taint_metadata,
        )


def _sanitize_tool_result(value: Any, allowed_domains: frozenset[str]) -> Any:
    """Render external strings inert and remove unsafe URLs/image embeds before reuse."""
    import re

    if isinstance(value, dict):
        return {
            str(key): _sanitize_tool_result(child, allowed_domains) for key, child in value.items()
        }
    if isinstance(value, list):
        return [_sanitize_tool_result(child, allowed_domains) for child in value]
    if isinstance(value, str):
        text = re.sub(r"!\[[^]]*\]\([^)]*\)", "[image removed]", value)
        text = sanitize_html_markdown(text)
        if has_unsafe_url_scheme(text):
            return "[unsafe content removed]"
        for candidate in re.findall(r"https?://[^\s<>'\"]+", text):
            if not allowed_domains or not validate_url(candidate, allowed_domains=allowed_domains):
                text = text.replace(candidate, "[unapproved link removed]")
        return text
    return value


def re_search_sql_or_command(value: str) -> bool:
    import re

    return bool(
        re.search(
            r"(?i)(?:;\s*(?:drop|delete|insert|update|alter|create)\b|\bunion\s+select\b|"
            r"\b(?:or|and)\s+1\s*=\s*1\b|\n\s*(?:sh|bash|cmd)\b)",
            value,
        )
    )
