from fastapi.testclient import TestClient

from app import API_VERSION, __version__


def test_api_info(client: TestClient) -> None:
    response = client.get("/api/v1/")

    assert response.status_code == 200
    body = response.json()
    assert body["name"] == "CALLISTO ECHO"
    assert body["version"] == __version__
    assert body["api_version"] == API_VERSION
    assert body["environment"] == "test"
    assert body["health_url"] == "/api/v1/health"
    assert body["docs_url"] == "/docs"
    assert body["openapi_url"] == "/api/v1/openapi.json"
