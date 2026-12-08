"""Secret redaction (log-leak protection). Pure: no FastAPI/SQLAlchemy needed."""

import logging

import pytest

from app.security.redaction import REDACTED, RedactingFilter, redact_text, redact_value

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJlMTIz"


@pytest.mark.parametrize(
    "text, leaked",
    [
        (f"token was {JWT}", JWT),
        ("Authorization: Bearer abc123SECRET", "abc123SECRET"),
        ("password=hunter2 user=ada", "hunter2"),
        ('{"refresh_token": "r-token-value"}', "r-token-value"),
        ("postgresql://app:s3cr3t-pass@db.example.com:5432/postgres", "s3cr3t-pass"),
        ("key sb_secret_AbCdEf123456 used", "sb_secret_AbCdEf123456"),
        ("Cookie: sessionid=abcdef", "abcdef"),
    ],
)
def test_redact_text_removes_secret(text: str, leaked: str) -> None:
    assert leaked not in redact_text(text)


def test_redact_text_keeps_harmless_text() -> None:
    assert redact_text("User 42 listed 3 profiles") == "User 42 listed 3 profiles"


def test_redact_value_masks_sensitive_keys_recursively() -> None:
    cleaned = redact_value(
        {
            "cookies": "a=b",
            "nested": {"api_key": "k-123", "label": "ok"},
            "list": [{"password": "p"}],
        }
    )
    assert cleaned["cookies"] == REDACTED
    assert cleaned["nested"]["api_key"] == REDACTED
    assert cleaned["nested"]["label"] == "ok"
    assert cleaned["list"][0]["password"] == REDACTED


def _emit(message: str, *args: object, exc: bool = False) -> str:
    records: list[str] = []

    class Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(self.format(record))

    handler = Capture()
    handler.addFilter(RedactingFilter())
    logger = logging.getLogger("callisto.test_redaction")
    logger.propagate = False
    logger.setLevel(logging.DEBUG)
    logger.addHandler(handler)
    try:
        if exc:
            try:
                raise RuntimeError(f"failed with Bearer {JWT}")
            except RuntimeError:
                logger.exception(message, *args)
        else:
            logger.info(message, *args)
    finally:
        logger.removeHandler(handler)
    return records[0]


def test_log_filter_redacts_message_and_args() -> None:
    line = _emit("login failed password=%s", "hunter2")
    assert "hunter2" not in line


def test_log_filter_redacts_tracebacks() -> None:
    line = _emit("boom", exc=True)
    assert JWT not in line
    assert "RuntimeError" in line
