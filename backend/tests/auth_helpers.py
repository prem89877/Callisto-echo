"""Helpers for minting Supabase-shaped JWTs in tests. No FastAPI imports on purpose."""

import base64
import hashlib
import hmac
import json
import time
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

PROJECT_URL = "https://abcdefghijklmnop.supabase.co"
ISSUER = f"{PROJECT_URL}/auth/v1"
AUDIENCE = "authenticated"
USER_ID = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
SESSION_ID = "0b6d7f0e-3c5a-4f0b-9d63-1d6c9c1d2a11"
HS_SECRET = "test-legacy-jwt-secret-0123456789-abcdefghij"
KID = "test-key-1"


def new_ec_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def new_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def private_pem(key: Any) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def jwks_for(*entries: tuple[Any, str, str]) -> dict[str, Any]:
    """Build a JWKS document from ``(private_key, kid, alg)`` tuples."""
    keys = []
    for private_key, kid, alg in entries:
        public = private_key.public_key()
        raw = ECAlgorithm.to_jwk(public) if alg == "ES256" else RSAAlgorithm.to_jwk(public)
        jwk = json.loads(raw)
        jwk.update({"kid": kid, "alg": alg, "use": "sig"})
        keys.append(jwk)
    return {"keys": keys}


def claims(**overrides: Any) -> dict[str, Any]:
    """Claims shaped like a real Supabase access token. ``None`` removes a claim."""
    now = int(time.time())
    base: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": USER_ID,
        "iat": now,
        "exp": now + 3600,
        "role": "authenticated",
        "email": "ada@example.com",
        "session_id": SESSION_ID,
        "aal": "aal1",
        "is_anonymous": False,
        "app_metadata": {"provider": "email", "providers": ["email"]},
        "user_metadata": {"email_verified": True, "is_admin": True},
    }
    base.update(overrides)
    return {k: v for k, v in base.items() if v is not None}


def make_token(
    key: Any,
    *,
    alg: str = "ES256",
    kid: str | None = KID,
    **claim_overrides: Any,
) -> str:
    headers = {"kid": kid} if kid else None
    return jwt.encode(claims(**claim_overrides), key, algorithm=alg, headers=headers)


def make_hs256_token(secret: str = HS_SECRET, **claim_overrides: Any) -> str:
    return jwt.encode(claims(**claim_overrides), secret, algorithm="HS256")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def forge_hs256_with_key_material(key_material: bytes, **claim_overrides: Any) -> str:
    """Classic algorithm-confusion token: HS256 signed using a *public key* as the secret.

    Built by hand because PyJWT refuses to sign with PEM material.
    """
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": KID}).encode())
    payload = _b64(json.dumps(claims(**claim_overrides)).encode())
    signing_input = f"{header}.{payload}".encode()
    signature = hmac.new(key_material, signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64(signature)}"


def unsigned_token(**claim_overrides: Any) -> str:
    header = _b64(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    payload = _b64(json.dumps(claims(**claim_overrides)).encode())
    return f"{header}.{payload}."
