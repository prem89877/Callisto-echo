from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from app.security.admin_access import AdminAccessDenied, AdminGrant, validate_admin_grant
from app.security.backup_security import EncryptedBackupManifest, validate_backup_manifest
from app.security.privacy_lifecycle import (
    IdentityProof,
    require_fresh_privacy_authorization,
    require_strong_recovery_proof,
)


def test_admin_requires_mfa_least_privilege_and_nonexpired_grant():
    actor, subject = uuid4(), uuid4()
    grant = AdminGrant(
        actor,
        "provider-defined-role",
        frozenset({"read_minimal_profile"}),
        subject,
        datetime.now(UTC) + timedelta(minutes=2),
        True,
    )
    assert (
        validate_admin_grant(
            grant,
            actor_user_id=actor,
            operation="read_minimal_profile",
            subject_user_id=subject,
            authentication_level="aal2",
        )
        == grant
    )
    with pytest.raises(AdminAccessDenied):
        validate_admin_grant(
            grant,
            actor_user_id=actor,
            operation="delete_account",
            subject_user_id=subject,
            authentication_level="aal2",
        )
    with pytest.raises(AdminAccessDenied):
        validate_admin_grant(
            grant,
            actor_user_id=actor,
            operation="read_minimal_profile",
            subject_user_id=subject,
            authentication_level="aal1",
        )


def test_emergency_access_requires_separate_approver():
    actor, subject = uuid4(), uuid4()
    grant = AdminGrant(
        actor,
        "role",
        frozenset({"read"}),
        subject,
        datetime.now(UTC) + timedelta(minutes=2),
        True,
        emergency=True,
        emergency_approval_reference="approval",
        approver_user_id=actor,
    )
    with pytest.raises(AdminAccessDenied):
        validate_admin_grant(
            grant,
            actor_user_id=actor,
            operation="read",
            subject_user_id=subject,
            authentication_level="aal2",
        )


def test_backup_manifest_requires_separate_key_reference_and_authenticated_encryption():
    manifest = EncryptedBackupManifest(
        "b1",
        "cipher-ref",
        "wrapped-key-ref",
        "kms-key-ref",
        "AES-256-GCM",
        datetime.now(UTC),
        "sha256:digest",
    )
    validate_backup_manifest(manifest)
    with pytest.raises(ValueError):
        validate_backup_manifest(
            EncryptedBackupManifest(
                "b1", "same", "wrapped", "same", "AES-256-GCM", datetime.now(UTC), "digest"
            )
        )


def test_recovery_and_privacy_require_strong_fresh_authorization():
    user = uuid4()
    proof = IdentityProof(user, "proof-ref", "passkey", True, True)
    require_strong_recovery_proof(proof, expected_user_id=user)
    with pytest.raises(PermissionError):
        require_strong_recovery_proof(
            IdentityProof(user, "proof", "email", True, False), expected_user_id=user
        )
    require_fresh_privacy_authorization(
        authentication_level="aal2", authorization_reference="authz"
    )
    with pytest.raises(PermissionError):
        require_fresh_privacy_authorization(
            authentication_level="aal1", authorization_reference="authz"
        )
