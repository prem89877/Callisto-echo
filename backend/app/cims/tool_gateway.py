"""CIMS-owned provider registry and execution boundary for AISL tool calls.

Provider adapters resolve scoped credentials internally. AISL receives only a CIMS
provider reference and never sees credential values.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlsplit, urlunsplit


class CIMSResolver(Protocol):
    async def resolve(self, host: str) -> list[str]: ...


class SystemCIMSResolver:
    async def resolve(self, host: str) -> list[str]:
        loop = asyncio.get_running_loop()
        rows = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        return list(dict.fromkeys(str(row[4][0]) for row in rows))


@dataclass(frozen=True, slots=True)
class CIMSRedirectTarget:
    url: str
    hostname: str
    pinned_addresses: tuple[str, ...]


class CIMSRedirectValidator:
    """Provider-side redirect validator. Call for every 3xx hop before reconnecting."""

    def __init__(self, resolver: CIMSResolver | None = None) -> None:
        self.resolver = resolver or SystemCIMSResolver()

    async def validate_redirect(
        self, url: str, *, allowed_domains: frozenset[str]
    ) -> CIMSRedirectTarget:
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").rstrip(".").lower()
            port = parts.port
        except ValueError as exc:
            raise PermissionError("cims_redirect_url_invalid") from exc
        if (
            parts.scheme.lower() != "https"
            or not host
            or parts.username
            or parts.password
            or port not in (None, 443)
            or "\\" in url
            or any(ord(char) < 32 for char in url)
        ):
            raise PermissionError("cims_redirect_https_required")
        try:
            ipaddress.ip_address(host)
            raise PermissionError("cims_redirect_ip_literal_blocked")
        except ValueError:
            if re.fullmatch(r"[0-9.]+", host):
                raise PermissionError("cims_redirect_numeric_host_blocked") from None
        try:
            host = host.encode("idna").decode("ascii")
            domains = {
                d.rstrip(".").lower().encode("idna").decode("ascii") for d in allowed_domains
            }
        except UnicodeError as exc:
            raise PermissionError("cims_redirect_hostname_invalid") from exc
        if not any(host == d or host.endswith("." + d) for d in domains):
            raise PermissionError("cims_redirect_domain_not_allowed")
        try:
            addresses = await self.resolver.resolve(host)
        except Exception as exc:
            raise PermissionError("cims_redirect_dns_failed") from exc
        if not addresses:
            raise PermissionError("cims_redirect_dns_empty")
        for address in addresses:
            try:
                ip = ipaddress.ip_address(address)
            except ValueError as exc:
                raise PermissionError("cims_redirect_dns_invalid") from exc
            if not ip.is_global:
                raise PermissionError("cims_redirect_private_ip_blocked")
        return CIMSRedirectTarget(
            urlunsplit(("https", host, parts.path or "/", parts.query, "")),
            host,
            tuple(dict.fromkeys(addresses)),
        )


@dataclass(frozen=True, slots=True)
class CIMSExecutionRequest:
    provider_ref: str
    operation: str
    arguments: dict[str, Any]
    timeout_seconds: float
    egress_pins: dict[str, tuple[str, ...]]
    credential_handle_ref: str | None
    credential_scopes: frozenset[str]
    allowed_redirect_domains: frozenset[str]
    redirect_validation_required: bool
    redirect_validator: CIMSRedirectValidator | None


class CIMSProviderAdapter(Protocol):
    supports_pinned_egress: bool
    supports_redirect_validation: bool

    async def execute(self, request: CIMSExecutionRequest) -> Any: ...


@dataclass(frozen=True, slots=True)
class CIMSProviderBinding:
    provider_ref: str
    allowed_operations: frozenset[str]
    adapter: CIMSProviderAdapter
    credential_handle_ref: str | None = None
    credential_required: bool = False
    credential_scopes: frozenset[str] = frozenset()
    required_scopes_by_operation: dict[str, frozenset[str]] | None = None
    allowed_redirect_domains: frozenset[str] = frozenset()
    returns_neia_source_ref: bool = False
    enabled: bool = True

    def __post_init__(self) -> None:
        if not re.fullmatch(r"cims:[A-Za-z0-9._:-]{1,128}", self.provider_ref):
            raise ValueError("invalid CIMS provider reference")
        if self.credential_handle_ref is not None and not re.fullmatch(
            r"cims-secret:[A-Za-z0-9._:-]{1,128}", self.credential_handle_ref
        ):
            raise ValueError("CIMS credential must be a secret-handle reference, never a value")
        if self.credential_required and self.credential_handle_ref is None:
            raise ValueError("required CIMS credential handle is missing")
        if self.credential_required and not self.credential_scopes:
            raise ValueError("required CIMS credential scopes are missing")
        scope_map = self.required_scopes_by_operation or {}
        if (self.credential_scopes or scope_map) and (
            not self.credential_required or self.credential_handle_ref is None
        ):
            raise ValueError("CIMS credential scopes require a scoped credential handle")
        if not set(scope_map).issubset(self.allowed_operations):
            raise ValueError("CIMS operation scope map references an unregistered operation")
        if any(not scopes.issubset(self.credential_scopes) for scopes in scope_map.values()):
            raise ValueError("CIMS operation requests a credential scope not granted to its handle")
        if not self.allowed_operations or any(
            not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", operation)
            for operation in self.allowed_operations
        ):
            raise ValueError("provider must declare valid allowed operations")
        for domain in self.allowed_redirect_domains:
            normalized = domain.rstrip(".").lower()
            if (
                not normalized
                or "*" in normalized
                or "/" in normalized
                or ":" in normalized
                or "@" in normalized
            ):
                raise ValueError("invalid CIMS redirect domain allowlist")


class CIMSProviderRegistry:
    """Actual provider/integration registry; deliberately separate from AISL ToolRegistry."""

    def __init__(self) -> None:
        self._providers: dict[str, CIMSProviderBinding] = {}

    def register(self, binding: CIMSProviderBinding) -> None:
        if binding.provider_ref in self._providers:
            raise ValueError("duplicate CIMS provider reference")
        self._providers[binding.provider_ref] = binding

    def resolve(self, provider_ref: str) -> CIMSProviderBinding:
        binding = self._providers.get(provider_ref)
        if binding is None or not binding.enabled:
            raise PermissionError("cims_provider_unavailable")
        return binding


class CIMSExecutor:
    """Callable expected by AISL ToolGateway; enforces provider capabilities per call."""

    is_cims_executor = True
    supports_pinned_egress = True
    supports_redirect_validation = True

    def __init__(
        self,
        registry: CIMSProviderRegistry,
        redirect_validator: CIMSRedirectValidator | None = None,
    ) -> None:
        self.registry = registry
        self.redirect_validator = redirect_validator

    def validate_tool_metadata(
        self,
        *,
        provider_ref: str,
        operations: frozenset[str],
        credential_required: bool,
        allowed_domains: frozenset[str],
        is_browser_tool: bool,
    ) -> bool:
        binding = self.registry.resolve(provider_ref)
        if not operations.issubset(binding.allowed_operations):
            return False
        if credential_required != binding.credential_required:
            return False
        if any(
            not (binding.required_scopes_by_operation or {})
            .get(operation, frozenset())
            .issubset(binding.credential_scopes)
            for operation in operations
        ):
            return False
        if not allowed_domains.issubset(binding.allowed_redirect_domains):
            return False
        if is_browser_tool and not binding.returns_neia_source_ref:
            return False
        return True

    async def __call__(
        self,
        provider_ref: str,
        operation: str,
        arguments: dict[str, Any],
        timeout_seconds: float,
        egress_pins: dict[str, tuple[str, ...]],
    ) -> Any:
        binding = self.registry.resolve(provider_ref)
        if operation not in binding.allowed_operations:
            raise PermissionError("cims_operation_not_registered")
        adapter = binding.adapter
        if egress_pins and not (
            getattr(adapter, "supports_pinned_egress", False)
            and getattr(adapter, "supports_redirect_validation", False)
        ):
            raise PermissionError("cims_adapter_egress_capability_missing")
        if egress_pins and (
            not binding.allowed_redirect_domains or any(not pins for pins in egress_pins.values())
        ):
            raise PermissionError("cims_redirect_policy_or_egress_pin_missing")
        if egress_pins and self.redirect_validator is None:
            raise PermissionError("cims_redirect_validator_unavailable")
        required_scopes = (binding.required_scopes_by_operation or {}).get(operation, frozenset())
        if not required_scopes.issubset(binding.credential_scopes):
            raise PermissionError("cims_least_privilege_scope_missing")
        request = CIMSExecutionRequest(
            provider_ref=provider_ref,
            operation=operation,
            arguments=arguments,
            timeout_seconds=timeout_seconds,
            egress_pins=egress_pins,
            credential_handle_ref=binding.credential_handle_ref,
            credential_scopes=required_scopes,
            allowed_redirect_domains=binding.allowed_redirect_domains,
            redirect_validation_required=bool(egress_pins),
            redirect_validator=self.redirect_validator,
        )
        return await asyncio.wait_for(adapter.execute(request), timeout=timeout_seconds)
