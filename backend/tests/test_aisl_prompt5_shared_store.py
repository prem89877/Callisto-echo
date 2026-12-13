from types import SimpleNamespace

import pytest
from sqlalchemy.dialects import postgresql

from app.aisl.tool_execution_store import SQLAlchemyToolExecutionStore


class FakeResult:
    def __init__(self, rowcount=0, scalar=None):
        self.rowcount = rowcount
        self._scalar = scalar

    def scalar_one_or_none(self):
        return self._scalar


class _Begin:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class FakeSession:
    def __init__(self, state):
        self.state = state
        self.statements = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    def begin(self):
        return _Begin()

    def get_bind(self):
        return SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))

    async def execute(self, statement):
        compiled = statement.compile(dialect=postgresql.dialect())
        sql = str(compiled)
        self.statements.append(sql)
        params = compiled.params
        if sql.lstrip().upper().startswith("DELETE"):
            return FakeResult(1)
        if sql.lstrip().upper().startswith("INSERT"):
            if params.get("namespace") == "idem":
                key = (params["namespace"], params["key_hash"], params["window_start"])
                if key in self.state:
                    return FakeResult(0)
                self.state[key] = params.get("payload_hash")
                return FakeResult(1)
            return FakeResult(self.state.get("allow_rowcount", 1))
        if sql.lstrip().upper().startswith("SELECT"):
            key = (params["namespace_1"], params["key_hash_1"], params["window_start_1"])
            return FakeResult(0, self.state.get(key))
        if sql.lstrip().upper().startswith("UPDATE"):
            return FakeResult(1)
        raise AssertionError(sql)


class FakeSessionFactory:
    def __init__(self):
        self.state = {}
        self.sessions = []

    def __call__(self):
        session = FakeSession(self.state)
        self.sessions.append(session)
        return session


@pytest.mark.asyncio
async def test_shared_store_idempotency_detects_duplicate_and_changed_payload():
    factory = FakeSessionFactory()
    store = SQLAlchemyToolExecutionStore(factory)
    assert (
        await store.reserve_idempotency(actor_id="u", idempotency_key="k", payload_hash="a" * 64)
        == "RESERVED"
    )
    assert (
        await store.reserve_idempotency(actor_id="u", idempotency_key="k", payload_hash="a" * 64)
        == "DUPLICATE"
    )
    assert (
        await store.reserve_idempotency(actor_id="u", idempotency_key="k", payload_hash="b" * 64)
        == "PAYLOAD_MISMATCH"
    )


@pytest.mark.asyncio
async def test_shared_store_rate_budget_upsert_is_atomic_and_cost_aware():
    factory = FakeSessionFactory()
    store = SQLAlchemyToolExecutionStore(factory)
    assert await store.allow(namespace="rate", key="u:t", limit=5, cost=1, now=120)
    factory.state["allow_rowcount"] = 0
    assert not await store.allow(namespace="budget", key="u:t", limit=5, cost=5, now=120)
    statements = "\n".join(sql for session in factory.sessions for sql in session.statements)
    assert "ON CONFLICT" in statements and "WHERE" in statements and "counter" in statements


@pytest.mark.asyncio
async def test_gateway_production_mode_fails_closed_without_shared_store():
    from types import SimpleNamespace

    from app.aisl.tool_security import ToolGateway, ToolRegistry

    gateway = ToolGateway(
        registry=ToolRegistry(),
        ingress=SimpleNamespace(),
        executor=lambda *args: None,
        production_mode=True,
    )
    result = await gateway.execute(
        tool_id="x",
        operation="x",
        arguments={},
        authorization=None,
        idempotency_key="k",
        run_id="r",
        step_id="s",
        actor_id="u",
    )
    assert result.reason == "shared_execution_store_required"
