"""Compatibility-guarded execution and explicit revalidation around the gateway."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.cims.compat.contracts import CompatibilityReport, ContractRegistry, allows
from app.cims.compat.contracts import CompatibilityState as S
from app.cims.compat.diagnostics import DiagnosticEvent, Diagnostics, safe_details
from app.cims.compat.errors import CanonicalError, ErrorMapper, canonical
from app.cims.compat.store import CompatibilityStore, RouteKey
from app.cims.foundation.domain import RouteType, TransportOutcome
from app.cims.foundation.gateway import IntegrationGateway
from app.cims.foundation.ports import AuthorizationPort, BrowserEvidencePort
from app.shared_types.failures import FailureClass


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    status: TransportOutcome
    state: S
    data: dict[str, Any] = field(default_factory=dict)
    error: CanonicalError | None = None
    provider_reference: str | None = None
    evidence_ref: str | None = None
    retry_after_seconds: float | None = None


class CompatibleExecutor:
    def __init__(
        self,
        gateway: IntegrationGateway,
        store: CompatibilityStore,
        contracts: ContractRegistry,
        *,
        errors: ErrorMapper | None = None,
        diagnostics: Diagnostics | None = None,
        authorization: AuthorizationPort | None = None,
        browser_evidence: BrowserEvidencePort | None = None,
    ) -> None:
        self._gateway, self._store, self._contracts = gateway, store, contracts
        self._errors = errors or ErrorMapper()
        self._diagnostics = diagnostics or Diagnostics()
        self._authorization = authorization
        self._browser_evidence = browser_evidence

    async def execute(
        self,
        *,
        provider_id: str,
        operation_id: str,
        route_type: RouteType,
        payload: dict[str, Any],
        correlation_id: str,
        subject_id: str,
        idempotency_key: str | None = None,
    ) -> ExecutionResult:
        key: RouteKey = (provider_id, operation_id, route_type)
        side_effecting = await self._store.side_effecting(provider_id, operation_id)
        state = await self._store.state(key)

        async def blocked(
            failure: FailureClass, event: str, ref: str | None = None
        ) -> ExecutionResult:
            error = canonical(failure)
            await self._emit(event, key, correlation_id, state, error, ref)
            return ExecutionResult(TransportOutcome.REJECTED, state, error=error, evidence_ref=ref)

        if not allows(state, side_effecting=side_effecting):
            return await blocked(FailureClass.POLICY, "route_blocked")
        request = self._contracts.validate_request(provider_id, operation_id, payload)
        if request.state == S.UNKNOWN:
            return await blocked(FailureClass.POLICY, "contract_missing")
        if request.state != S.HEALTHY:
            return await blocked(FailureClass.INVALID_REQUEST, "request_invalid")

        if route_type == RouteType.BROWSER:
            report = await self._page(provider_id, operation_id, correlation_id)
            if report.state == S.UNKNOWN:
                return await blocked(FailureClass.DEPENDENCY_UNAVAILABLE, "evidence_missing")
            if report.state != S.HEALTHY:
                state, ref = await self._drift(key, report, correlation_id, side_effecting)
                if not allows(state, side_effecting=side_effecting):
                    return await blocked(FailureClass.POLICY, "page_incompatible", ref)

        result = await self._gateway.invoke(
            provider_id=provider_id,
            operation_id=operation_id,
            route_type=route_type,
            payload=payload,
            correlation_id=correlation_id,
            subject_id=subject_id,
            idempotency_key=idempotency_key,
            side_effecting=side_effecting,
        )
        if result.status != TransportOutcome.ACCEPTED:
            error = self._errors.map(result, side_effecting=side_effecting)
            await self._emit("provider_error", key, correlation_id, state, error, None, result.data)
            status = result.status
            if error and error.failure == FailureClass.OUTCOME_UNCERTAIN:
                status = TransportOutcome.UNCERTAIN
            return ExecutionResult(
                status,
                state,
                error=error,
                provider_reference=result.provider_reference,
                retry_after_seconds=result.retry_after_seconds,
            )

        body = dict(result.data)
        meta = body.pop("_meta", None)
        version = meta.get("api_version") if isinstance(meta, dict) else None
        report = self._contracts.validate_response(provider_id, operation_id, body, version)
        drift_ref: str | None = None
        if report.state != S.HEALTHY:
            state, drift_ref = await self._drift(key, report, correlation_id, side_effecting)
        if report.state in (S.UNSAFE, S.UNKNOWN):
            # The provider accepted the call, so a side effect may exist: never report failure.
            failure = (
                FailureClass.OUTCOME_UNCERTAIN if side_effecting else FailureClass.INVALID_RESPONSE
            )
            return ExecutionResult(
                TransportOutcome.UNCERTAIN if side_effecting else TransportOutcome.FAILED,
                state,
                error=canonical(failure),
                provider_reference=result.provider_reference,
                evidence_ref=drift_ref,
            )
        return ExecutionResult(
            result.status,
            state,
            data=body,
            provider_reference=result.provider_reference,
            evidence_ref=drift_ref,
        )

    async def revalidate(
        self,
        *,
        provider_id: str,
        operation_id: str,
        route_type: RouteType,
        actor_id: str,
        correlation_id: str,
        sample_response: dict[str, Any] | None = None,
        api_version: str | None = None,
    ) -> S:
        """Restore a route from fresh evidence. AASF must allow the actor.

        API routes need a fresh response sample; Browser routes are re-inspected by NEIA.
        """
        allowed = self._authorization is not None and await self._authorization.authorize(
            provider_id=provider_id,
            operation_id=f"cims.compatibility.revalidate:{operation_id}",
            subject_id=actor_id,
            correlation_id=correlation_id,
        )
        if allowed is not True:
            raise PermissionError("AASF did not authorize revalidation")
        key: RouteKey = (provider_id, operation_id, route_type)
        if route_type == RouteType.BROWSER:
            report = await self._page(provider_id, operation_id, correlation_id)
        else:
            report = self._contracts.validate_response(
                provider_id, operation_id, sample_response, api_version
            )
        if report.state == S.HEALTHY:
            state, ref = await self._store.restore(
                key, report, actor_id=actor_id, correlation_id=correlation_id
            )
            await self._emit("route_restored", key, correlation_id, state, None, ref)
            return state
        if report.state == S.UNKNOWN:
            return await self._store.state(key)
        side_effecting = await self._store.side_effecting(provider_id, operation_id)
        state, _ = await self._drift(key, report, correlation_id, side_effecting)
        return state

    async def _page(
        self, provider_id: str, operation_id: str, correlation_id: str
    ) -> CompatibilityReport:
        if self._browser_evidence is None:
            return CompatibilityReport(S.UNKNOWN)
        try:
            evidence = await self._browser_evidence.inspect(
                provider_id=provider_id,
                operation_id=operation_id,
                correlation_id=correlation_id,
            )
        except Exception:
            return CompatibilityReport(S.UNKNOWN)
        return self._contracts.validate_page(provider_id, operation_id, evidence)

    async def _drift(
        self, key: RouteKey, report: CompatibilityReport, correlation_id: str, side_effecting: bool
    ) -> tuple[S, str]:
        state, ref = await self._store.observe(key, report, correlation_id=correlation_id)
        security = any(f.code in ("origin_mismatch", "page_anomaly") for f in report.findings)
        await self._emit(
            "compatibility_drift",
            key,
            correlation_id,
            state,
            None,
            ref,
            pause=not allows(state, side_effecting=side_effecting),
            security=security,
        )
        return state, ref

    async def _emit(
        self,
        event: str,
        key: RouteKey,
        correlation_id: str,
        state: S,
        error: CanonicalError | None,
        ref: str | None,
        data: dict[str, Any] | None = None,
        *,
        pause: bool = False,
        security: bool = False,
    ) -> None:
        await self._diagnostics.emit(
            DiagnosticEvent(
                event=event,
                correlation_id=correlation_id,
                provider_id=key[0],
                operation_id=key[1],
                route_type=key[2].value,
                state=state.value,
                failure=error.failure.value if error else None,
                severity=error.severity.value if error else None,
                evidence_ref=ref,
                details=safe_details(data or {}),
            ),
            pause=pause,
            security=security,
        )
