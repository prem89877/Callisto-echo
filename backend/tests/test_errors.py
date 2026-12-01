from fastapi.testclient import TestClient


def test_unknown_route_returns_json_404(client: TestClient) -> None:
    response = client.get("/does-not-exist")

    assert response.status_code == 404
    error = response.json()["error"]
    assert error["code"] == "not_found"
    assert error["request_id"] == response.headers["x-request-id"]


def test_wrong_method_returns_json_405(client: TestClient) -> None:
    response = client.post("/api/v1/health")

    assert response.status_code == 405
    assert response.json()["error"]["code"] == "method_not_allowed"
    assert "allow" in response.headers


def test_validation_error_is_consistent_and_hides_input(client: TestClient) -> None:
    response = client.get("/_test/validate", params={"count": "not-a-number"})

    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "validation_error"
    assert error["details"][0]["field"] == "query.count"
    assert "not-a-number" not in response.text


def test_app_error_uses_its_status_and_code(client: TestClient) -> None:
    response = client.get("/_test/app-error")

    assert response.status_code == 409
    error = response.json()["error"]
    assert error["code"] == "conflict"
    assert error["message"] == "Nope."


def test_unhandled_exception_returns_safe_500(client: TestClient) -> None:
    response = client.get("/_test/boom")

    assert response.status_code == 500
    error = response.json()["error"]
    assert error["code"] == "internal_server_error"
    assert error["request_id"] == response.headers["x-request-id"]
    assert "super-secret-token-123" not in response.text
    assert "Traceback" not in response.text
    assert "RuntimeError" not in response.text
