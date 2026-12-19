"""A service-role secret must not reach logs, Settings dumps, error text or LLM-bound context."""

import base64
import io
import json
import logging

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.core.logging_config import configure_logging
from app.security.redaction import redact_text
from app.security.sensitive_data import (
    Classification,
    SensitiveDataDetector,
    destination_allowed,
    safe_log_value,
)


def _b64(data: dict[str, str]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


SIGNATURE = "CANARYSIGNATURE0123456789abcdef"
JWT_SERVICE_ROLE = f"{_b64({'alg': 'HS256'})}.{_b64({'role': 'service_role'})}.{SIGNATURE}"
SB_SECRET = "sb_secret_CANARYSECRETVALUE0123456789"
OPAQUE = "CANARYSECRETVALUE0123456789"
CANARIES = (JWT_SERVICE_ROLE, SB_SECRET, SIGNATURE, OPAQUE)


def _clean(text: str) -> bool:
    return not any(canary in text for canary in CANARIES)


@pytest.mark.parametrize("key", [SB_SECRET, JWT_SERVICE_ROLE])
def test_settings_rejects_service_role_key_without_echoing_it(key: str) -> None:
    with pytest.raises(ValidationError) as excinfo:
        Settings(_env_file=None, supabase_anon_key=key)
    assert _clean(str(excinfo.value)) and _clean(repr(excinfo.value))


def test_log_pipeline_redacts_service_role_secret() -> None:
    settings = Settings(_env_file=None)
    configure_logging(settings)
    stream = io.StringIO()
    handler = logging.getLogger("callisto").handlers[0]
    original = handler.setStream(stream)  # type: ignore[attr-defined]
    try:
        log = logging.getLogger("callisto.canary")
        log.info("key=%s", SB_SECRET)
        log.info("Authorization: Bearer %s", JWT_SERVICE_ROLE)
        log.warning("service_role_key=%s", OPAQUE)
        try:
            raise RuntimeError(f"boom {JWT_SERVICE_ROLE} {SB_SECRET}")
        except RuntimeError:
            log.exception("handler failed")
    finally:
        handler.setStream(original)  # type: ignore[attr-defined]
    output = stream.getvalue()
    assert "handler failed" in output and "[REDACTED]" in output
    assert _clean(output)
    assert _clean(redact_text(f"{SB_SECRET} {JWT_SERVICE_ROLE} service_role_key={OPAQUE}"))


@pytest.mark.parametrize(
    "text",
    [
        f"use {SB_SECRET}",
        f"token {JWT_SERVICE_ROLE}",
        f"service_role_key={OPAQUE}",
        f"SUPABASE_SERVICE_ROLE_KEY={OPAQUE}",
    ],
)
def test_llm_bound_context_never_carries_service_role_secret(text: str) -> None:
    detector = SensitiveDataDetector()
    scan = detector.scan(text)
    assert any(f.classification == Classification.SECRET for f in scan.findings)
    assert _clean(safe_log_value(text, detector))
    assert not destination_allowed(Classification.SECRET, "llm_provider")
