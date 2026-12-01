from fastapi.testclient import TestClient

ALLOWED = "http://localhost:3000"
DENIED = "https://evil.example.com"


def test_preflight_allowed_origin(client: TestClient) -> None:
    response = client.options(
        "/api/v1/health",
        headers={
            "Origin": ALLOWED,
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "content-type",
        },
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == ALLOWED
    assert "access-control-allow-credentials" not in response.headers
    assert "GET" in response.headers["access-control-allow-methods"]


def test_preflight_disallowed_origin(client: TestClient) -> None:
    response = client.options(
        "/api/v1/health",
        headers={"Origin": DENIED, "Access-Control-Request-Method": "GET"},
    )

    assert response.status_code == 400
    assert "access-control-allow-origin" not in response.headers


def test_simple_request_allowed_origin(client: TestClient) -> None:
    response = client.get("/api/v1/health", headers={"Origin": ALLOWED})

    assert response.headers["access-control-allow-origin"] == ALLOWED
    assert "x-request-id" in response.headers["access-control-expose-headers"].lower()


def test_simple_request_disallowed_origin_gets_no_cors_headers(client: TestClient) -> None:
    response = client.get("/api/v1/health", headers={"Origin": DENIED})

    assert "access-control-allow-origin" not in response.headers


def test_wildcard_is_never_returned(client: TestClient) -> None:
    response = client.get("/api/v1/health", headers={"Origin": ALLOWED})

    assert response.headers["access-control-allow-origin"] != "*"


def test_cors_headers_present_on_500(client: TestClient) -> None:
    response = client.get("/_test/boom", headers={"Origin": ALLOWED})

    assert response.status_code == 500
    assert response.headers["access-control-allow-origin"] == ALLOWED


def test_preflight_allows_authorization_header_for_protected_route(client: TestClient) -> None:
    response = client.options(
        "/api/v1/auth/me",
        headers={
            "Origin": ALLOWED,
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization",
        },
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == ALLOWED
    assert "authorization" in response.headers["access-control-allow-headers"].lower()


def test_preflight_rejects_unexpected_header(client: TestClient) -> None:
    response = client.options(
        "/api/v1/auth/me",
        headers={
            "Origin": ALLOWED,
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "x-user-id",
        },
    )

    assert response.status_code == 400


def test_unauthorized_response_carries_cors_headers(client: TestClient) -> None:
    response = client.get("/api/v1/auth/me", headers={"Origin": ALLOWED})

    assert response.status_code == 401
    assert response.headers["access-control-allow-origin"] == ALLOWED


def test_credentials_can_be_enabled_explicitly(make_settings) -> None:
    from app.main import create_app

    app = create_app(make_settings(cors_allow_credentials=True))
    with TestClient(app) as test_client:
        response = test_client.options(
            "/api/v1/health",
            headers={
                "Origin": ALLOWED,
                "Access-Control-Request-Method": "GET",
            },
        )
    assert response.status_code == 200
    assert response.headers["access-control-allow-credentials"] == "true"
