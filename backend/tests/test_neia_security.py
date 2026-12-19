import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.neia.security import (
    NEIASecurityError,
    provenance_from_wire,
    redact_security_payload,
    validate_aasf_receipt,
    validate_cims_decision,
)


def test_provenance_is_untrusted_and_tainted():
    p = provenance_from_wire(
        {
            "source_id": "s1",
            "origin": "https://user:secret@Shop.Test:443/path",
            "frame_id": "f1",
            "content_kind": "accessibility",
        }
    )
    assert p.origin == "https://shop.test"
    assert p.trust == "untrusted"
    assert "web-content" in p.taint


def test_provenance_rejects_opaque_origin():
    with pytest.raises(NEIASecurityError, match="NEIA_PROVENANCE_ORIGIN_INVALID"):
        provenance_from_wire({"origin": "file:///etc/passwd", "content_kind": "document"})


def test_cims_requires_reviewed_allowed_exact_operation_and_browser_route():
    base = {
        "origin": "https://shop.test",
        "review_status": "reviewed",
        "automation": "allowed",
        "allowed_operations": ["inspect"],
        "restricted_operations": [],
        "route": "browser",
        "human_steps": [],
    }
    validate_cims_decision(base, origin="HTTPS://Shop.Test:443/page", operation="inspect")
    with pytest.raises(NEIASecurityError, match="CIMS_OPERATION_BLOCKED"):
        validate_cims_decision(base, origin="https://shop.test", operation="pay")
    with pytest.raises(NEIASecurityError, match="CIMS_ROUTE_NOT_BROWSER"):
        validate_cims_decision(
            {**base, "route": "api"},
            origin="https://shop.test",
            operation="inspect",
        )
    with pytest.raises(NEIASecurityError, match="CIMS_ROUTE_NOT_API"):
        validate_cims_decision(
            base,
            origin="https://shop.test",
            operation="inspect",
            expected_route="api",
        )
    with pytest.raises(NEIASecurityError, match="CIMS_MANUAL_REQUIRED"):
        validate_cims_decision(
            {**base, "route": "unknown"},
            origin="https://shop.test",
            operation="inspect",
        )
    with pytest.raises(NEIASecurityError, match="CIMS_OPERATION_BLOCKED"):
        validate_cims_decision(
            {**base, "allowed_operations": "inspect"},
            origin="https://shop.test",
            operation="ins",
        )
    with pytest.raises(NEIASecurityError, match="CIMS_HUMAN_STEP_REQUIRED"):
        validate_cims_decision(
            {**base, "human_steps": "otp"},
            origin="https://shop.test",
            operation="inspect",
        )
    with pytest.raises(NEIASecurityError, match="CIMS_REVIEW_REQUIRED"):
        validate_cims_decision(
            {**base, "origin": "file://"},
            origin="file:///etc/passwd",
            operation="inspect",
        )


def test_aasf_receipt_is_bound_verified_tz_aware_and_unexpired():
    req = {"request_id": "r1", "target_fingerprint": "f1"}
    future = (datetime.now(UTC) + timedelta(minutes=1)).isoformat()
    receipt = {
        "decision": "approved",
        "request_id": "r1",
        "target_fingerprint": "f1",
        "authorization_ref": "aasf:r1",
        "expires_at": future,
    }
    validate_aasf_receipt(receipt, req, verified=True)
    with pytest.raises(NEIASecurityError, match="AASF_APPROVAL_DENIED"):
        validate_aasf_receipt(receipt, req, verified=False)
    with pytest.raises(NEIASecurityError, match="AASF_RECEIPT_INVALID"):
        validate_aasf_receipt({**receipt, "expires_at": "2026-12-31T00:00:00"}, req, verified=True)
    with pytest.raises(NEIASecurityError, match="AASF_RECEIPT_MISMATCH"):
        validate_aasf_receipt(
            {**receipt, "request_id": ""},
            {"request_id": "", "target_fingerprint": "f1"},
            verified=True,
        )


def test_redaction_preserves_non_secret_words_and_redacts_secrets():
    payload = {
        "password": "x",
        "upi_pin": "1234",
        "atmPin": "9999",
        "shipping_city": "Pune",
        "opinion": "good",
    }
    assert redact_security_payload(payload) == {
        "password": "[REDACTED]",
        "upi_pin": "[REDACTED]",
        "atmPin": "[REDACTED]",
        "shipping_city": "Pune",
        "opinion": "good",
    }


# ---- shared TS/Python parity table -------------------------------------------------------------

_PARITY = json.loads(
    (
        Path(__file__).resolve().parents[2] / "neia" / "tests" / "fixtures" / "cims-parity.json"
    ).read_text("utf-8")
)
_CAMEL_TO_SNAKE = {
    "allowedOperations": "allowed_operations",
    "restrictedOperations": "restricted_operations",
    "requiredAuthentication": "required_authentication",
    "humanSteps": "human_steps",
    "reviewStatus": "review_status",
    "providerRef": "provider_ref",
}


def _to_python_decision(raw: dict) -> dict:
    return {_CAMEL_TO_SNAKE.get(key, key): value for key, value in raw.items()}


@pytest.mark.parametrize("case", _PARITY["cases"], ids=[c["name"] for c in _PARITY["cases"]])
def test_cims_decisions_match_the_typescript_implementation(case):
    decision = (
        None
        if case.get("capability", 1) is None
        else _to_python_decision({**_PARITY["base"], **case.get("set", {})})
    )
    code = "OK"
    try:
        validate_cims_decision(
            decision,  # type: ignore[arg-type]
            origin=case.get("requestOrigin", _PARITY["origin"]),
            operation=case["operation"],
            expected_route=case.get("expectedRoute", "browser"),
        )
    except NEIASecurityError as error:
        code = error.code
    assert code == case["expected"]


# ---- redaction ---------------------------------------------------------------------------------


def test_usage_metrics_pincodes_and_bare_numbers_survive_redaction():
    payload = {
        "tokenCount": 1200,
        "inputTokens": 5,
        "outputTokens": 7,
        "maxTokens": 9,
        "latencyMs": 40,
        "pincode": "560001",
        "ts": 123456,
        "footprint": "x",
    }
    assert redact_security_payload(payload) == payload


@pytest.mark.parametrize(
    "key",
    [
        "password",
        "newPassword",
        "otp",
        "userOtp",
        "oneTimeCode",
        "cookie",
        "Set-Cookie",
        "authorization",
        "cvv",
        "cvc",
        "upiPin",
        "atm_pin",
        "pin",
        "apiKey",
        "x-api-key",
        "authToken",
        "access_token",
        "refreshToken",
        "sessionToken",
        "csrfToken",
        "token",
        "sessionId",
        "jwt",
        "cardNumber",
        "card_number",
        "privateKey",
    ],
)
def test_credentials_are_redacted_by_key(key):
    assert redact_security_payload({key: "value-1"})[key] == "[REDACTED]"


def test_secret_values_in_free_text_are_redacted_only_in_context():
    text = redact_security_payload("Your OTP is 123456. Bearer abc.def password=hunter2 pin: 4321")
    for secret in ("123456", "abc.def", "hunter2", "4321"):
        assert secret not in text
    assert redact_security_payload("order 123456 shipped") == "order 123456 shipped"
    assert redact_security_payload({"code": "482913"})["code"] == "[REDACTED]"
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdEFGH"
    assert redact_security_payload(f"see {jwt}") == "see [REDACTED]"


def test_only_luhn_valid_card_numbers_are_redacted():
    assert redact_security_payload("card 4111 1111 1111 1111 ok") == "card [REDACTED] ok"
    assert redact_security_payload("ref 1234 5678 9012 3456") == "ref 1234 5678 9012 3456"


def test_redaction_is_safe_for_exceptions_and_cycles():
    error = redact_security_payload(ValueError("login failed password=hunter2"))
    assert error["name"] == "ValueError" and "hunter2" not in error["message"]
    loop: dict = {"a": 1}
    loop["self"] = loop
    assert redact_security_payload(loop)["self"] == "[CIRCULAR]"
