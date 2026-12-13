"""Logical Sensitive Vault contract owned by UMCS, not ordinary vector retrieval.

This repository provides the boundary and security requirements. A deployment injects a
concrete KMS/object-store adapter; no local plaintext fallback is provided.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from app.security.data_protection import Classification


@dataclass(frozen=True, slots=True)
class VaultObjectRef:
    object_id: str
    owner_user_id: str
    classification: Classification
    key_reference: str


class SensitiveVaultAdapter(Protocol):
    async def put(
        self,
        *,
        owner_user_id: str,
        classification: Classification,
        plaintext: bytes,
        retention_until: str | None = None,
    ) -> VaultObjectRef: ...
    async def get(
        self,
        *,
        owner_user_id: str,
        object_id: str,
        permitted_classification: Classification,
        aasf_permit_ref: str,
    ) -> bytes: ...
    async def delete(self, *, owner_user_id: str, object_id: str) -> None:
        """Idempotently delete object bytes and associated data-key material."""
        ...


REQUIRED_VAULT_CONTROLS = {
    "at_rest": "Envelope encryption using a managed KMS key; data keys per object or tenant scope",
    "in_transit": "TLS 1.2+ (TLS 1.3 preferred) between API, UMCS and storage",
    "key_management": "KMS/HSM-backed keys, rotation, separation of duties, no keys in source or "
    "logs",
    "least_privilege": "Owner-scoped access; service identity can decrypt only after AASF permit",
    "audit": "Append-only access, denied access, deletion and key-use evidence",
    "retention": "Explicit retention metadata and scheduled expiry enforcement",
    "deletion": "Delete object plus key/data-key material; record tombstone and verify provider "
    "deletion",
    "retrieval": "Never place SECRET plaintext or vault references in ordinary vector retrieval",
}


class ClassificationStore(Protocol):
    """UMCS persistence adapter; only AISL-authorized classification results are accepted."""

    async def store_classification(
        self,
        *,
        owner_user_id: str,
        resource_type: str,
        resource_id: str,
        classification: Classification,
        reason: str,
        policy_version: str,
    ) -> None: ...
    async def classification_for(
        self, *, owner_user_id: str, resource_type: str, resource_id: str
    ) -> Classification: ...
