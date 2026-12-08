"""Account recovery and privacy lifecycle adapter contracts (fail closed by default).

The identity provider, UMCS, storage owners and downstream processors are separate systems.
This module defines orchestration preconditions only; no fake export/deletion endpoint is
created and no request is reported complete until every owner returns verified evidence.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol
from uuid import UUID


@dataclass(frozen=True, slots=True)
class IdentityProof:
    user_id: UUID
    proof_reference: str
    method: str
    verified: bool
    phishing_resistant: bool
    session_id: str | None = None


class IdentityRecoveryProvider(Protocol):
    async def verify_recovery_identity(self, *, user_id: UUID,
                                      challenge_reference: str) -> IdentityProof: ...
    async def revoke_all_sessions(self, *, user_id: UUID,
                                  reason_reference: str) -> int: ...


class UserDataLifecycleProvider(Protocol):
    async def export_user_data(self, *, user_id: UUID,
                               authorization_reference: str) -> str: ...
    async def delete_user_data(self, *, user_id: UUID,
                               deletion_request_reference: str) -> str: ...
    async def verify_deletion_propagation(self, *, user_id: UUID,
                                          deletion_request_reference: str) -> bool: ...


def require_strong_recovery_proof(proof: IdentityProof, *, expected_user_id: UUID) -> None:
    if proof.user_id != expected_user_id or not proof.proof_reference or not proof.verified:
        raise PermissionError("strong identity verification failed")
    if not proof.method or not proof.phishing_resistant:
        raise PermissionError("account recovery requires an approved phishing-resistant proof")


def require_fresh_privacy_authorization(*, authentication_level: str,
                                        authorization_reference: str) -> None:
    if authentication_level.lower() != "aal2" or not authorization_reference:
        raise PermissionError("fresh AASF authorization and MFA are required")


async def verified_deletion(provider: UserDataLifecycleProvider, *, user_id: UUID,
                            deletion_request_reference: str) -> str:
    if not deletion_request_reference:
        raise ValueError("deletion request reference required")
    result_reference = await provider.delete_user_data(
        user_id=user_id, deletion_request_reference=deletion_request_reference)
    if not result_reference or not await provider.verify_deletion_propagation(
        user_id=user_id, deletion_request_reference=deletion_request_reference):
        raise RuntimeError("deletion propagation is not verified; request remains incomplete")
    return result_reference
