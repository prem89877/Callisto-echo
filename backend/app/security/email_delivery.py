"""Trusted outbound email boundary. Production must inject a provider-backed sender."""
from typing import Protocol


class SensitiveVerificationEmailSender(Protocol):
    async def send_verification_code(self, *, email: str, code: str,
                                     expires_in_seconds: int, purpose: str) -> None: ...
