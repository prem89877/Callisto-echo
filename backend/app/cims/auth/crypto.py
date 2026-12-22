"""Encryption at rest for CIMS credentials. Missing or invalid key configuration fails closed."""

from __future__ import annotations

import base64
import binascii
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_ENV = "CIMS_CREDENTIAL_ENCRYPTION_KEY"
KEY_ID_ENV = "CIMS_CREDENTIAL_ENCRYPTION_KEY_ID"
PREVIOUS_KEY_ENV = "CIMS_CREDENTIAL_ENCRYPTION_KEY_PREVIOUS"
PREVIOUS_KEY_ID_ENV = "CIMS_CREDENTIAL_ENCRYPTION_KEY_ID_PREVIOUS"


class EncryptionError(RuntimeError):
    """Messages never include key or plaintext material."""


@dataclass(frozen=True, slots=True)
class Ciphertext:
    key_id: str
    blob: str  # base64(nonce || ciphertext+tag)


class EncryptionProvider(Protocol):
    """Replace with a KMS-backed implementation when the platform has one."""

    @property
    def active_key_id(self) -> str: ...

    def encrypt(self, plaintext: str, context: tuple[str, ...]) -> Ciphertext: ...

    def decrypt(self, value: Ciphertext, context: tuple[str, ...]) -> str: ...


def _aad(context: tuple[str, ...]) -> bytes:
    return json.dumps(["cims-credential", *context], separators=(",", ":")).encode()


class AesGcmEncryptionProvider:
    """AES-256-GCM. ``context`` is authenticated, so a row copied elsewhere will not decrypt."""

    def __init__(self, keys: Mapping[str, bytes], active_key_id: str) -> None:
        if active_key_id not in keys:
            raise EncryptionError("active encryption key is not configured")
        if any(not key_id or len(key) != 32 for key_id, key in keys.items()):
            raise EncryptionError("every encryption key needs an id and exactly 32 bytes")
        self._ciphers = {key_id: AESGCM(key) for key_id, key in keys.items()}
        self._active = active_key_id

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> AesGcmEncryptionProvider:
        env = os.environ if env is None else env

        def load(key_env: str, id_env: str) -> tuple[str, bytes] | None:
            raw, key_id = env.get(key_env, "").strip(), env.get(id_env, "").strip()
            if not raw and not key_id:
                return None
            try:
                key = base64.b64decode(raw, validate=True)
            except (binascii.Error, ValueError):
                raise EncryptionError(f"{key_env} is not valid base64") from None
            if not key_id or len(key) != 32:
                raise EncryptionError(f"{key_env} needs {id_env} and 32 decoded bytes")
            return key_id, key

        active = load(KEY_ENV, KEY_ID_ENV)
        if active is None:
            raise EncryptionError(f"{KEY_ENV} is not configured")
        previous = load(PREVIOUS_KEY_ENV, PREVIOUS_KEY_ID_ENV)
        if previous and previous[0] == active[0]:
            raise EncryptionError("previous and active key ids must differ")
        keys = dict([active] + ([previous] if previous else []))
        return cls(keys, active[0])

    @property
    def active_key_id(self) -> str:
        return self._active

    def encrypt(self, plaintext: str, context: tuple[str, ...]) -> Ciphertext:
        nonce = os.urandom(12)
        sealed = self._ciphers[self._active].encrypt(nonce, plaintext.encode(), _aad(context))
        return Ciphertext(self._active, base64.b64encode(nonce + sealed).decode())

    def decrypt(self, value: Ciphertext, context: tuple[str, ...]) -> str:
        cipher = self._ciphers.get(value.key_id)
        if cipher is None:
            raise EncryptionError("ciphertext key is not available")
        try:
            raw = base64.b64decode(value.blob, validate=True)
            return cipher.decrypt(raw[:12], raw[12:], _aad(context)).decode()
        except (InvalidTag, ValueError):
            raise EncryptionError("credential could not be decrypted") from None
