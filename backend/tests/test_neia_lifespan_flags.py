"""App startup refuses NEIA dev flags in production, and only in production."""

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.neia.flags import NEIAUnsafeFlagsError
from tests.helpers import PROD_DB_URL, SettingsFactory

UNSAFE = {
    "NEIA_REQUIRE_CAPABILITIES": "0",
    "NEIA_ALLOW_LEGACY_APPROVALS": "1",
    "NEIA_NO_SANDBOX": "1",
    "NEIA_ALLOW_PRIVATE_HOSTS": "1",
}


@pytest.mark.parametrize(("name", "value"), sorted(UNSAFE.items()))
def test_production_startup_fails_with_a_dev_flag(
    make_settings: SettingsFactory, monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv(name, value)
    settings = make_settings(
        app_env="production",
        database_url=PROD_DB_URL,
        frontend_url="https://app.example.com",
        cors_origins=["https://app.example.com"],
    )
    with pytest.raises(NEIAUnsafeFlagsError) as caught:
        with TestClient(create_app(settings)):
            pass
    assert caught.value.flags == (name,)
    assert value not in str(caught.value)


@pytest.mark.parametrize(("name", "value"), sorted(UNSAFE.items()))
def test_non_production_startup_allows_a_dev_flag(
    make_settings: SettingsFactory, monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv(name, value)
    with TestClient(create_app(make_settings())) as client:
        assert client.get("/api/v1/health").status_code == 200
