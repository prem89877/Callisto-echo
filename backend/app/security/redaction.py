"""Secret redaction for logs and audit details. Standard library only."""

import logging
import re
import traceback
from collections.abc import Mapping
from typing import Any, Final

REDACTED: Final = "[REDACTED]"
_MAX_DEPTH: Final = 10

_SENSITIVE_KEY_NAMES: Final = (
    r"passwords?|passwd|pwd|secrets?|tokens?|api[_-]?key|apikey|authorization|cookies?|set-cookie|"
    r"service[_-]?role[_-]?key|access[_-]?token|refresh[_-]?token|otp|private[_-]?key|"
    r"local[_-]?storage|session[_-]?storage|storage[_-]?state"
)
_SENSITIVE_KEY: Final = re.compile(
    rf"(?i)^(?:[\w-]*[_-])?(?:{_SENSITIVE_KEY_NAMES})(?:[_-][\w-]*)?$"
)

_JWT: Final = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
_BEARER: Final = re.compile(r"(?i)\b(bearer)\s+[^\s\"',;]+")
_SB_SECRET: Final = re.compile(r"sb_secret_[A-Za-z0-9_-]+")
_URL_CREDENTIALS: Final = re.compile(
    r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*://)(?P<user>[^\s:/@]+):(?P<pw>[^\s@/]+)@"
)
_KEY_VALUE: Final = re.compile(
    rf"(?i)(?P<key>[\"']?(?:{_SENSITIVE_KEY_NAMES})[\"']?\s*[:=]\s*)(?P<quote>[\"']?)"
    r"(?P<value>[^\s\"',;&}]+)"
)


def redact_text(text: str) -> str:
    """Mask JWTs, bearer tokens, service keys, URL passwords and ``key=value`` secrets."""
    text = _JWT.sub(REDACTED, text)
    text = _BEARER.sub(rf"\1 {REDACTED}", text)
    text = _SB_SECRET.sub(REDACTED, text)
    text = _URL_CREDENTIALS.sub(rf"\g<scheme>\g<user>:{REDACTED}@", text)
    return _KEY_VALUE.sub(lambda m: f"{m['key']}{m['quote']}{REDACTED}", text)


def is_sensitive_key(key: str) -> bool:
    return bool(_SENSITIVE_KEY.match(str(key)))


def redact_value(value: Any, _depth: int = 0) -> Any:
    """Recursively redact strings; values under sensitive keys are replaced entirely."""
    if _depth > _MAX_DEPTH:
        return REDACTED
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        return {
            str(k): REDACTED if is_sensitive_key(str(k)) else redact_value(v, _depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, list | tuple | set | frozenset):
        return [redact_value(v, _depth + 1) for v in value]
    return value


class RedactingFilter(logging.Filter):
    """Logging filter that redacts the message, its arguments and any traceback text.

    Attach it to *handlers* (not only loggers) so records propagated from child loggers
    are also covered.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # malformed format args must not break logging
            message = str(record.msg)
        record.msg = redact_text(message)
        record.args = None
        if record.exc_info:
            text = "".join(traceback.format_exception(*record.exc_info))
            record.exc_text = redact_text(text)
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = redact_text(record.exc_text)
        return True
