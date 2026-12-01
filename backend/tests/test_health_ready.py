from fastapi.testclient import TestClient

from app.main import create_app
from tests.helpers import SECRET, UNREACHABLE_DB_URL, SettingsFactory


def test_ready_when_database_is_reachable(make_settings: SettingsFactory, sqlite_url: str) -> None:
    app = create_app(make_settings(database_url=sqlite_url))

    with TestClient(app) as client:
        response = client.get("/api/v1/health/ready")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ready"
    assert body["application"] == {"status": "ok"}
    assert body["database"]["status"] == "ok"
    assert body["database"]["latency_ms"] is not None
    assert "x-request-id" in response.headers


def test_not_ready_when_database_is_not_configured(client: TestClient) -> None:
    response = client.get("/api/v1/health/ready")

    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "not_ready"
    assert body["application"] == {"status": "ok"}
    assert body["database"]["status"] == "not_configured"


def test_not_ready_when_database_is_unreachable(make_settings: SettingsFactory) -> None:
    app = create_app(make_settings(database_url=UNREACHABLE_DB_URL))

    with TestClient(app) as client:  # the app must still start
        response = client.get("/api/v1/health/ready")

    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "not_ready"
    assert body["application"] == {"status": "ok"}
    assert body["database"]["status"] == "unavailable"
    assert body["database"]["reason"] == "connection_failed"
    assert body["database"]["latency_ms"] is None
    assert SECRET not in response.text
    assert "127.0.0.1" not in response.text


def test_liveness_ignores_database_state(make_settings: SettingsFactory) -> None:
    app = create_app(make_settings(database_url=UNREACHABLE_DB_URL))

    with TestClient(app) as client:
        assert client.get("/api/v1/health/ready").status_code == 503
        live = client.get("/api/v1/health")

    assert live.status_code == 200
    assert live.json()["status"] == "ok"
    assert "database" not in live.json()


def test_liveness_without_database_configuration(client: TestClient) -> None:
    assert client.get("/api/v1/health").status_code == 200


def test_openapi_documents_readiness(client: TestClient) -> None:
    operation = client.get("/api/v1/openapi.json").json()["paths"]["/api/v1/health/ready"]["get"]

    assert {"200", "503"} <= set(operation["responses"])
