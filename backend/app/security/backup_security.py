"""Backup security contract; no local plaintext or locally managed key fallback."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol


@dataclass(frozen=True, slots=True)
class EncryptedBackupManifest:
    backup_id: str
    ciphertext_reference: str
    wrapped_data_key_reference: str
    kms_key_reference: str
    encryption_algorithm: str
    created_at: datetime
    integrity_digest: str


class BackupSecurityProvider(Protocol):
    async def create_encrypted_backup(self, *, source_snapshot_reference: str,
                                      retention_until: datetime) -> EncryptedBackupManifest: ...
    async def verify_integrity(self, *, manifest: EncryptedBackupManifest) -> bool: ...
    async def restore_to_isolated_target(self, *, manifest: EncryptedBackupManifest,
                                         target_reference: str,
                                         restore_approval_reference: str) -> str: ...
    async def expire_backup(self, *, manifest: EncryptedBackupManifest,
                            deletion_approval_reference: str) -> None: ...


def validate_backup_manifest(manifest: EncryptedBackupManifest) -> None:
    """Reject manifests that co-locate key material or claim plaintext storage."""
    required = (manifest.backup_id, manifest.ciphertext_reference,
                manifest.wrapped_data_key_reference, manifest.kms_key_reference,
                manifest.encryption_algorithm, manifest.integrity_digest)
    if not all(required):
        raise ValueError("backup manifest is incomplete")
    if manifest.ciphertext_reference == manifest.kms_key_reference:
        raise ValueError("encryption key reference must be separate from backup data")
    algorithm = manifest.encryption_algorithm.upper()
    if "AES" not in algorithm and "CHACHA" not in algorithm:
        raise ValueError(
                "backup encryption algorithm is not an approved authenticated-encryption family")
    if manifest.created_at.tzinfo is None:
        raise ValueError("backup timestamp must be timezone-aware")


async def verified_restore(provider: BackupSecurityProvider, *, manifest: EncryptedBackupManifest,
                           target_reference: str, restore_approval_reference: str) -> str:
    validate_backup_manifest(manifest)
    if not restore_approval_reference:
        raise PermissionError("restore requires an explicit approved restore reference")
    if not await provider.verify_integrity(manifest=manifest):
        raise ValueError("backup integrity verification failed; restore blocked")
    return await provider.restore_to_isolated_target(
        manifest=manifest, target_reference=target_reference,
        restore_approval_reference=restore_approval_reference,
    )
