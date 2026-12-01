from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.main import create_app
from tests.helpers import PROD_DB_URL, SettingsFactory


def test_swagger_ui_is_served(client: TestClient) -> None:
    response = client.get("/docs")

    assert response.status_code == 200
    assert "swagger-ui" in response.text.lower()


def test_redoc_is_served(client: TestClient) -> None:
    response = client.get("/redoc")

    assert response.status_code == 200
    assert "redoc" in response.text.lower()


def test_openapi_schema_describes_endpoints(client: TestClient) -> None:
    response = client.get("/api/v1/openapi.json")

    assert response.status_code == 200
    schema = response.json()
    assert schema["info"]["title"] == "CALLISTO ECHO"
    assert "/api/v1/health" in schema["paths"]
    assert "/api/v1/" in schema["paths"]
    health_ok = schema["paths"]["/api/v1/health"]["get"]["responses"]["200"]
    assert health_ok["content"]["application/json"]["schema"]["$ref"].endswith("/HealthResponse")
    assert "500" in schema["paths"]["/api/v1/health"]["get"]["responses"]


def test_docs_are_disabled_in_production(make_settings: SettingsFactory) -> None:
    app: FastAPI = create_app(
        make_settings(
            app_env="production",
            database_url=PROD_DB_URL,
            frontend_url="https://app.example.com",
            cors_origins=["https://app.example.com"],
        )
    )

    with TestClient(app) as client:
        assert client.get("/docs").status_code == 404
        assert client.get("/redoc").status_code == 404
        assert client.get("/api/v1/openapi.json").status_code == 404
        assert client.get("/api/v1/health").status_code == 200
        assert client.get("/api/v1/").json()["docs_url"] is None
