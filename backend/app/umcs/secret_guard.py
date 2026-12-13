"""Authentication-secret guard for UMCS (standard library only).

UMCS must never persist third-party website passwords, UPI PINs, card security codes or
similar authentication secrets - not in ordinary memory, not in short-term context, not in
the Sensitive Vault. This is a deterministic last-line guard at the UMCS storage boundary.
AISL still owns detection/classification; this guard only fails closed.
"""

from __future__ import annotations

import re

_FORBIDDEN_FIELD_NAMES = re.compile(
    r"(?:password|passwd|passphrase|upi[_ -]?pin|pin[_ -]?code|\bpin\b|cvv|cvc|"
    r"security[_ -]?code|card[_ -]?(?:number|pan)|login[_ -]?secret)",
    re.I,
)
# Value patterns require an explicit assignment/"is" so ordinary prose such as
# "password reset flow" is not blocked.
_FORBIDDEN_VALUES = (
    # The value after ":", "=" or "is" must look like the secret itself (digits), so prose such
    # as "The CVV is printed on the back" or "UPI PIN is required" is not blocked.
    re.compile(
        r"\b(?:cvv2?|cvc2?|card\s+security\s+code)\s*(?:[:=]|\bis\b)\s*\d{3,4}\b",
        re.I,
    ),
    re.compile(
        r"\b(?:upi[\s_-]*pin|atm[\s_-]*pin)\s*(?:[:=]|\bis\b)\s*\d{4,6}\b",
        re.I,
    ),
    re.compile(
        r"\b(?:website\s+|login\s+|account\s+|wifi\s+)?(?:password|passphrase|passwd)"
        r"\s*(?:[:=]|\bis\b)\s*\S{3,}",
        re.I,
    ),
    # Phrasings WITHOUT a ":", "=" or "is" between label and value ("card CVV 123 exp 04/29",
    # "my UPI PIN 482913"). The value must be a bare 3-4 digit CVV/CVC or a 4-6 digit PIN, so
    # prose such as "CVV codes are three digits" or "PIN setup flow" is not blocked.
    re.compile(
        r"\b(?:cvv2?|cvc2?|card\s+(?:security|verification)\s+(?:code|value))\b"
        r"[\s:=#-]*(?:is\s+)?\d{3,4}\b",
        re.I,
    ),
    re.compile(
        r"\b(?:upi|atm|(?:debit|credit)\s+card|card)[\s_-]*pin\b[\s:=#-]*(?:is\s+)?\d{4,6}\b",
        re.I,
    ),
)


class AuthenticationSecretRejected(ValueError):
    """Raised (a ValueError, so APIs map it to 422) when an authentication secret is detected."""


def reject_authentication_secrets(
    *, field_names: tuple[str, ...] = (), text: str | None = None
) -> None:
    if any(_FORBIDDEN_FIELD_NAMES.search(name) for name in field_names):
        raise AuthenticationSecretRejected("Authentication secrets must not be stored by UMCS.")
    if text and any(pattern.search(text) for pattern in _FORBIDDEN_VALUES):
        raise AuthenticationSecretRejected("Authentication secrets must not be stored by UMCS.")
