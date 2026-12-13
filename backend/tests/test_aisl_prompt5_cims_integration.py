import pytest

from app.cims.tool_gateway import (
    CIMSExecutionRequest,
    CIMSExecutor,
    CIMSProviderBinding,
    CIMSProviderRegistry,
)


class FakeProvider:
    supports_pinned_egress = True
    supports_redirect_validation = True

    def __init__(self):
        self.requests = []

    async def execute(self, request: CIMSExecutionRequest):
        self.requests.append(request)
        return {"ok": True}


@pytest.mark.asyncio
async def test_cims_resolves_provider_and_keeps_credentials_as_handle_only():
    provider = FakeProvider()
    registry = CIMSProviderRegistry()
    registry.register(
        CIMSProviderBinding(
            "cims:search", frozenset({"search"}), provider, "cims-secret:search-token"
        )
    )
    executor = CIMSExecutor(registry)
    result = await executor("cims:search", "search", {"query": "x"}, 2.0, {})
    assert result == {"ok": True}
    assert provider.requests[0].credential_handle_ref == "cims-secret:search-token"
    assert not hasattr(provider.requests[0], "credential_value")


@pytest.mark.asyncio
async def test_cims_blocks_provider_without_pinned_egress_and_redirect_capability():
    class UnsafeProvider(FakeProvider):
        supports_redirect_validation = False

    registry = CIMSProviderRegistry()
    registry.register(CIMSProviderBinding("cims:fetch", frozenset({"fetch"}), UnsafeProvider()))
    with pytest.raises(PermissionError, match="egress_capability_missing"):
        await CIMSExecutor(registry)("cims:fetch", "fetch", {}, 2.0, {"$.url": ("8.8.8.8",)})


def test_cims_rejects_raw_credentials_and_duplicate_or_disabled_providers():
    with pytest.raises(ValueError, match="secret-handle"):
        CIMSProviderBinding("cims:x", frozenset({"read"}), FakeProvider(), "plain-secret")
    registry = CIMSProviderRegistry()
    binding = CIMSProviderBinding("cims:x", frozenset({"read"}), FakeProvider())
    registry.register(binding)
    with pytest.raises(ValueError, match="duplicate"):
        registry.register(binding)
    with pytest.raises(PermissionError, match="unavailable"):
        registry.resolve("cims:missing")


@pytest.mark.asyncio
async def test_cims_rejects_unregistered_operations():
    registry = CIMSProviderRegistry()
    registry.register(CIMSProviderBinding("cims:x", frozenset({"read"}), FakeProvider()))
    with pytest.raises(PermissionError, match="operation_not_registered"):
        await CIMSExecutor(registry)("cims:x", "delete", {}, 2.0, {})


def test_cims_requires_scoped_secret_handle_when_provider_needs_credentials():
    with pytest.raises(ValueError, match="required CIMS credential handle"):
        CIMSProviderBinding(
            "cims:private", frozenset({"read"}), FakeProvider(), credential_required=True
        )


def test_cims_provider_metadata_must_cover_tool_permissions_domains_and_browser_ref():
    provider = FakeProvider()
    registry = CIMSProviderRegistry()
    registry.register(
        CIMSProviderBinding(
            "cims:search",
            frozenset({"search"}),
            provider,
            allowed_redirect_domains=frozenset({"example.com"}),
            returns_neia_source_ref=True,
        )
    )
    executor = CIMSExecutor(registry)
    assert executor.validate_tool_metadata(
        provider_ref="cims:search",
        operations=frozenset({"search"}),
        credential_required=False,
        allowed_domains=frozenset({"example.com"}),
        is_browser_tool=True,
    )
    assert not executor.validate_tool_metadata(
        provider_ref="cims:search",
        operations=frozenset({"delete"}),
        credential_required=False,
        allowed_domains=frozenset(),
        is_browser_tool=False,
    )
    assert not executor.validate_tool_metadata(
        provider_ref="cims:search",
        operations=frozenset({"search"}),
        credential_required=False,
        allowed_domains=frozenset({"evil.example"}),
        is_browser_tool=False,
    )


@pytest.mark.asyncio
async def test_cims_redirect_validator_rechecks_allowlist_and_all_dns_addresses():
    from app.cims.tool_gateway import CIMSRedirectValidator

    class Resolver:
        def __init__(self, addresses):
            self.addresses = addresses

        async def resolve(self, host):
            return self.addresses

    validator = CIMSRedirectValidator(Resolver(["8.8.8.8"]))
    safe = await validator.validate_redirect(
        "https://api.example.com/next", allowed_domains=frozenset({"example.com"})
    )
    assert safe.hostname == "api.example.com" and safe.pinned_addresses == ("8.8.8.8",)
    with pytest.raises(PermissionError, match="domain_not_allowed"):
        await validator.validate_redirect(
            "https://evil.example/next", allowed_domains=frozenset({"example.com"})
        )
    private = CIMSRedirectValidator(Resolver(["8.8.8.8", "10.0.0.2"]))
    with pytest.raises(PermissionError, match="private_ip_blocked"):
        await private.validate_redirect(
            "https://api.example.com/next", allowed_domains=frozenset({"example.com"})
        )


@pytest.mark.asyncio
async def test_cims_executor_requires_redirect_validator_for_url_capable_provider():
    provider = FakeProvider()
    registry = CIMSProviderRegistry()
    registry.register(
        CIMSProviderBinding(
            "cims:fetch",
            frozenset({"fetch"}),
            provider,
            allowed_redirect_domains=frozenset({"example.com"}),
        )
    )
    with pytest.raises(PermissionError, match="redirect_validator_unavailable"):
        await CIMSExecutor(registry)("cims:fetch", "fetch", {}, 2.0, {"$.url": ("8.8.8.8",)})
    from app.cims.tool_gateway import CIMSRedirectValidator

    validator = CIMSRedirectValidator()
    # The adapter receives the redirect policy object; it is responsible for calling it on each hop.
    executor = CIMSExecutor(registry, redirect_validator=validator)
    result = await executor("cims:fetch", "fetch", {}, 2.0, {"$.url": ("8.8.8.8",)})
    assert result == {"ok": True}
    assert provider.requests[0].redirect_validation_required
    assert provider.requests[0].redirect_validator is validator


@pytest.mark.asyncio
async def test_full_aisl_to_cims_gateway_passes_pinned_egress_and_redirect_policy():
    from types import SimpleNamespace

    from pydantic import BaseModel, ConfigDict

    from app.aasf.contracts import AuthorizationRequest
    from app.aisl.tool_security import ToolDefinition, ToolGateway, ToolRegistry, ToolRisk
    from app.aisl.types import AISLOutcome

    class UrlArgs(BaseModel):
        model_config = ConfigDict(extra="forbid", strict=True)
        url: str

    class Resolver:
        async def resolve(self, host):
            return ["8.8.8.8"]

    class Ingress:
        async def inspect(self, **kwargs):
            return SimpleNamespace(result=SimpleNamespace(outcome=AISLOutcome.ALLOW, findings=()))

    provider = FakeProvider()
    registry = CIMSProviderRegistry()
    registry.register(
        CIMSProviderBinding(
            "cims:fetch",
            frozenset({"public_search"}),
            provider,
            allowed_redirect_domains=frozenset({"example.com"}),
        )
    )
    from app.cims.tool_gateway import CIMSRedirectValidator

    redirect_validator = CIMSRedirectValidator(Resolver())
    cims_executor = CIMSExecutor(registry, redirect_validator=redirect_validator)
    tool_registry = ToolRegistry()
    tool_registry.register(
        ToolDefinition(
            "fetch_tool",
            "fetch",
            "1",
            "Fetch",
            UrlArgs,
            frozenset({"public_search"}),
            frozenset({"read"}),
            ToolRisk.LOW,
            "cims:fetch",
            allowed_domains=frozenset({"example.com"}),
        )
    )
    params = {"url": "https://api.example.com/data"}
    auth = AuthorizationRequest(
        authenticated_user_id="u1",
        resource_owner_id="u1",
        original_user_instruction="fetch URL",
        authorization_scope=("public_search", "read"),
        wore_run_id="r1",
        execution_step_id="s1",
        action="public_search",
        target="fetch_tool",
        parameters=params,
        session_required=False,
    )
    gateway = ToolGateway(
        registry=tool_registry, ingress=Ingress(), executor=cims_executor, resolver=Resolver()
    )
    result = await gateway.execute(
        tool_id="fetch_tool",
        operation="public_search",
        arguments=params,
        authorization=auth,
        idempotency_key="cims-integration-1",
        run_id="r1",
        step_id="s1",
        actor_id="u1",
    )
    assert result.executed
    request = provider.requests[0]
    assert request.egress_pins == {"$.url": ("8.8.8.8",)}
    assert request.allowed_redirect_domains == frozenset({"example.com"})
    assert request.redirect_validator is redirect_validator


def test_cims_credential_scopes_require_a_secret_handle_and_declared_scope():
    with pytest.raises(ValueError, match="scoped credential handle"):
        CIMSProviderBinding(
            "cims:private",
            frozenset({"read"}),
            FakeProvider(),
            credential_scopes=frozenset({"records.read"}),
            required_scopes_by_operation={"read": frozenset({"records.read"})},
        )
    with pytest.raises(ValueError, match="scope not granted"):
        CIMSProviderBinding(
            "cims:private",
            frozenset({"read"}),
            FakeProvider(),
            credential_handle_ref="cims-secret:records",
            credential_required=True,
            credential_scopes=frozenset({"records.read"}),
            required_scopes_by_operation={"read": frozenset({"records.write"})},
        )


@pytest.mark.asyncio
async def test_cims_passes_only_declared_least_privilege_operation_scopes():
    provider = FakeProvider()
    registry = CIMSProviderRegistry()
    registry.register(
        CIMSProviderBinding(
            "cims:records",
            frozenset({"read"}),
            provider,
            credential_handle_ref="cims-secret:records-read",
            credential_required=True,
            credential_scopes=frozenset({"records.read"}),
            required_scopes_by_operation={"read": frozenset({"records.read"})},
        )
    )
    await CIMSExecutor(registry)("cims:records", "read", {}, 2.0, {})
    request = provider.requests[0]
    assert request.credential_handle_ref == "cims-secret:records-read"
    assert request.credential_scopes == frozenset({"records.read"})
    assert "records.write" not in request.credential_scopes
