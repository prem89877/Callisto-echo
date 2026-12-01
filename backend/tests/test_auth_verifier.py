"""JWT verification tests. Pure PyJWT/cryptography: no FastAPI or database needed."""

import base64
import json
import logging
import time
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import pytest
from cryptography.hazmat.primitives import serialization

from app.auth.exceptions import (
    InvalidTokenError,
    TokenExpiredError,
)
from app.auth.verifier import (
    ASYMMETRIC_ALGORITHMS,
    SYMMETRIC_ALGORITHMS,
    JwtVerifierConfig,
    SharedSecretKeyProvider,
    SupabaseJwtVerifier,
)
from tests.auth_helpers import (
    AUDIENCE,
    HS_SECRET,
    ISSUER,
    SESSION_ID,
    USER_ID,
    forge_hs256_with_key_material,
    make_hs256_token,
    make_token,
    new_ec_key,
    new_rsa_key,
    unsigned_token,
)


class StaticKey:
    """Test key provider returning one fixed verification key."""

    def __init__(self, key: Any) -> None:
        self._key = key

    def get_key(self, token: str) -> Any:
        return self._key


def asymmetric_verifier(private_key: Any, *, leeway: int = 10) -> SupabaseJwtVerifier:
    return SupabaseJwtVerifier(
        JwtVerifierConfig(ISSUER, AUDIENCE, ASYMMETRIC_ALGORITHMS, leeway),
        StaticKey(private_key.public_key()),
    )


def secret_verifier(secret: str = HS_SECRET) -> SupabaseJwtVerifier:
    return SupabaseJwtVerifier(
        JwtVerifierConfig(ISSUER, AUDIENCE, SYMMETRIC_ALGORITHMS),
        SharedSecretKeyProvider(secret),
    )


@pytest.fixture(scope="module")
def ec_key() -> Any:
    return new_ec_key()


@pytest.fixture(scope="module")
def rsa_key() -> Any:
    return new_rsa_key()


# --- valid tokens -------------------------------------------------------------------------


def test_valid_es256_token_yields_verified_identity(ec_key: Any) -> None:
    user = asymmetric_verifier(ec_key).verify(make_token(ec_key))

    assert user.id == UUID(USER_ID)
    assert user.email == "ada@example.com"
    assert user.role == "authenticated"
    assert user.is_anonymous is False
    assert user.session_id == UUID(SESSION_ID)
    assert user.authentication_level == "aal1"
    assert user.auth_provider == "email"
    assert user.token_expires_at > datetime.now(UTC)


def test_valid_rs256_token(rsa_key: Any) -> None:
    user = asymmetric_verifier(rsa_key).verify(make_token(rsa_key, alg="RS256"))

    assert str(user.id) == USER_ID


def test_valid_legacy_hs256_token() -> None:
    user = secret_verifier().verify(make_hs256_token())

    assert str(user.id) == USER_ID


def test_user_metadata_is_never_exposed(ec_key: Any) -> None:
    user = asymmetric_verifier(ec_key).verify(make_token(ec_key))

    dumped = user.model_dump()
    assert "user_metadata" not in dumped
    assert "is_admin" not in str(dumped)


def test_optional_claims_may_be_absent(ec_key: Any) -> None:
    token = make_token(ec_key, email=None, session_id=None, aal=None, app_metadata=None)

    user = asymmetric_verifier(ec_key).verify(token)

    assert user.email is None
    assert user.session_id is None
    assert user.auth_provider is None


def test_anonymous_flag_is_reported(ec_key: Any) -> None:
    user = asymmetric_verifier(ec_key).verify(make_token(ec_key, is_anonymous=True, email=None))

    assert user.is_anonymous is True


def test_frontend_supplied_identity_claims_cannot_override_sub(ec_key: Any) -> None:
    other = "11111111-1111-4111-8111-111111111111"
    token = make_token(ec_key, user_id=other, uid=other)

    assert str(asymmetric_verifier(ec_key).verify(token).id) == USER_ID


# --- expiry ---------------------------------------------------------------------------------


def test_expired_token_raises_token_expired(ec_key: Any) -> None:
    token = make_token(ec_key, exp=int(time.time()) - 3600, iat=int(time.time()) - 7200)

    with pytest.raises(TokenExpiredError):
        asymmetric_verifier(ec_key).verify(token)


def test_expiry_within_leeway_is_accepted(ec_key: Any) -> None:
    token = make_token(ec_key, exp=int(time.time()) - 3)

    assert asymmetric_verifier(ec_key, leeway=10).verify(token)


def test_expiry_beyond_leeway_is_rejected(ec_key: Any) -> None:
    token = make_token(ec_key, exp=int(time.time()) - 30)

    with pytest.raises(TokenExpiredError):
        asymmetric_verifier(ec_key, leeway=10).verify(token)


def test_forged_expired_token_is_invalid_not_expired(ec_key: Any) -> None:
    """Expiry must not be reported for a token whose signature is bad."""
    forged = make_token(new_ec_key(), exp=int(time.time()) - 3600)

    with pytest.raises(InvalidTokenError) as info:
        asymmetric_verifier(ec_key).verify(forged)

    assert not isinstance(info.value, TokenExpiredError)
    assert info.value.reason == "invalid_signature"


def test_token_not_yet_valid_is_rejected(ec_key: Any) -> None:
    token = make_token(ec_key, nbf=int(time.time()) + 3600)

    with pytest.raises(InvalidTokenError):
        asymmetric_verifier(ec_key).verify(token)


# --- signature, issuer, audience, claims ----------------------------------------------------


def test_token_signed_by_another_key_is_rejected(ec_key: Any) -> None:
    token = make_token(new_ec_key())

    with pytest.raises(InvalidTokenError) as info:
        asymmetric_verifier(ec_key).verify(token)

    assert info.value.reason == "invalid_signature"


def test_tampered_payload_is_rejected(ec_key: Any) -> None:
    header, payload, signature = make_token(ec_key).split(".")
    claims_dict = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims_dict["sub"] = "22222222-2222-4222-8222-222222222222"
    forged = base64.urlsafe_b64encode(json.dumps(claims_dict).encode()).rstrip(b"=").decode()

    with pytest.raises(InvalidTokenError):
        asymmetric_verifier(ec_key).verify(f"{header}.{forged}.{signature}")


def test_incorrect_issuer_is_rejected(ec_key: Any) -> None:
    token = make_token(ec_key, iss="https://evil.supabase.co/auth/v1")

    with pytest.raises(InvalidTokenError) as info:
        asymmetric_verifier(ec_key).verify(token)

    assert info.value.reason == "invalid_issuer"


def test_incorrect_audience_is_rejected(ec_key: Any) -> None:
    with pytest.raises(InvalidTokenError) as info:
        asymmetric_verifier(ec_key).verify(make_token(ec_key, aud="some-other-audience"))

    assert info.value.reason == "invalid_audience"


def test_audience_list_containing_expected_value_is_accepted(ec_key: Any) -> None:
    token = make_token(ec_key, aud=["other", AUDIENCE])

    assert asymmetric_verifier(ec_key).verify(token)


@pytest.mark.parametrize("claim", ["exp", "sub", "aud", "iss"])
def test_missing_required_claim_is_rejected(ec_key: Any, claim: str) -> None:
    token = make_token(ec_key, **{claim: None})

    with pytest.raises(InvalidTokenError) as info:
        asymmetric_verifier(ec_key).verify(token)

    assert info.value.reason == "missing_claim"


@pytest.mark.parametrize("sub", ["not-a-uuid", "", "12345", "admin"])
def test_non_uuid_subject_is_rejected(ec_key: Any, sub: str) -> None:
    with pytest.raises(InvalidTokenError):
        asymmetric_verifier(ec_key).verify(make_token(ec_key, sub=sub))


@pytest.mark.parametrize("role", ["anon", "service_role", "admin", None])
def test_non_authenticated_roles_are_rejected(ec_key: Any, role: str | None) -> None:
    with pytest.raises(InvalidTokenError) as info:
        asymmetric_verifier(ec_key).verify(make_token(ec_key, role=role))

    assert info.value.reason == "unexpected_role"


# --- algorithm confusion & malformed input --------------------------------------------------


def test_none_algorithm_is_rejected(ec_key: Any) -> None:
    with pytest.raises(InvalidTokenError) as info:
        asymmetric_verifier(ec_key).verify(unsigned_token())

    assert info.value.reason == "algorithm_not_allowed"


def test_hs256_token_signed_with_public_key_is_rejected(ec_key: Any) -> None:
    public_pem = ec_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    forged = forge_hs256_with_key_material(public_pem)

    with pytest.raises(InvalidTokenError) as info:
        asymmetric_verifier(ec_key).verify(forged)

    assert info.value.reason == "algorithm_not_allowed"


def test_asymmetric_token_is_rejected_in_legacy_secret_mode(ec_key: Any) -> None:
    with pytest.raises(InvalidTokenError) as info:
        secret_verifier().verify(make_token(ec_key))

    assert info.value.reason == "algorithm_not_allowed"


def test_rs256_token_is_rejected_when_only_es256_key_is_known(ec_key: Any, rsa_key: Any) -> None:
    with pytest.raises(InvalidTokenError):
        asymmetric_verifier(ec_key).verify(make_token(rsa_key, alg="RS256"))


def test_wrong_legacy_secret_is_rejected() -> None:
    with pytest.raises(InvalidTokenError) as info:
        secret_verifier().verify(make_hs256_token(secret="x" * 40))

    assert info.value.reason == "invalid_signature"


@pytest.mark.parametrize(
    "token",
    [
        "",
        " ",
        "abc",
        "a.b",
        "a.b.c",
        "a.b.c.d",
        "....",
        "eyJhbGciOiJFUzI1NiJ9.e30.",
        "not a jwt at all",
        "Bearer abc.def.ghi",
        "\x00.\x00.\x00",
        "ä.ö.ü",
    ],
)
def test_malformed_tokens_are_rejected(ec_key: Any, token: str) -> None:
    with pytest.raises(InvalidTokenError):
        asymmetric_verifier(ec_key).verify(token)


def test_oversized_token_is_rejected_without_parsing(ec_key: Any) -> None:
    with pytest.raises(InvalidTokenError) as info:
        asymmetric_verifier(ec_key).verify("a." + "b" * 10_000 + ".c")

    assert info.value.reason == "malformed"


def test_verifier_refuses_none_algorithm_configuration() -> None:
    with pytest.raises(ValueError):
        SupabaseJwtVerifier(JwtVerifierConfig(ISSUER, AUDIENCE, ("none",)), StaticKey("x"))


def test_verifier_requires_an_algorithm() -> None:
    with pytest.raises(ValueError):
        SupabaseJwtVerifier(JwtVerifierConfig(ISSUER, AUDIENCE, ()), StaticKey("x"))


def test_empty_shared_secret_is_refused() -> None:
    with pytest.raises(ValueError):
        SharedSecretKeyProvider("")


# --- logging --------------------------------------------------------------------------------


def test_tokens_never_appear_in_logs(ec_key: Any, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    good = make_token(ec_key)
    bad = make_token(new_ec_key())
    verifier = asymmetric_verifier(ec_key)

    verifier.verify(good)
    with pytest.raises(InvalidTokenError):
        verifier.verify(bad)

    assert good not in caplog.text
    assert bad not in caplog.text
