from datetime import datetime

from fastapi.testclient import TestClient

from app import API_VERSION, __version__
from app.main import create_app
from tests.helpers import SettingsFactory


def test_health_returns_status_version_and_environment(client: TestClient) -> None:
    response = client.get("/api/v1/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["api_version"] == API_VERSION
    assert body["version"] == __version__
    assert body["environment"] == "test"
    assert body["app_name"] == "CALLISTO ECHO"
    assert datetime.fromisoformat(body["timestamp"]).tzinfo is not None


def test_health_sets_request_id_header(client: TestClient) -> None:
    response = client.get("/api/v1/health")

    assert len(response.headers["x-request-id"]) >= 8


def test_incoming_valid_request_id_is_echoed(client: TestClient) -> None:
    response = client.get("/api/v1/health", headers={"X-Request-ID": "my-request-0001"})

    assert response.headers["x-request-id"] == "my-request-0001"


def test_invalid_request_id_is_replaced(client: TestClient) -> None:
    response = client.get("/api/v1/health", headers={"X-Request-ID": "bad id!"})

    assert response.headers["x-request-id"] != "bad id!"


def test_prefix_is_configurable(make_settings: SettingsFactory) -> None:
    app = create_app(make_settings(api_v1_prefix="/backend/v1"))

    with TestClient(app) as client:
        assert client.get("/backend/v1/health").status_code == 200
        assert client.get("/api/v1/health").status_code == 404
