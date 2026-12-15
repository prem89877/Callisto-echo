from app.neia.security import redact_security_payload

SECRETS = ("hunter2-fake", "918273", "abc.def-fakebearer", "4111 1111 1111 1111", "sidvalue-fake")
TEXT = (
    "password is hunter2-fake; OTP: 918273; Bearer abc.def-fakebearer; "
    "card 4111 1111 1111 1111\nCookie: sid=sidvalue-fake"
)


def test_fake_secrets_are_redacted_like_typescript() -> None:
    out = str(redact_security_payload({"message": TEXT, "nested": [TEXT]}))
    assert not any(secret in out for secret in SECRETS), out
