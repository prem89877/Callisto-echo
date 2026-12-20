"""Centralised, validated application settings."""

import json
import os
import re
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Final, Literal, Self, get_args
from urllib.parse import urlparse

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError

from app.security.secrets_guard import looks_like_service_role_key

if TYPE_CHECKING:
    from app.aisl.provenance_signing import ProvenanceKeyRing

# backend/ directory (app/core/config.py -> parents[2]).
BASE_DIR: Final = Path(__file__).resolve().parents[2]

AppEnv = Literal["development", "test", "production"]
JwtMode = Literal["jwks", "legacy_secret"]

_PREFIX_PATTERN: Final = re.compile(r"^/[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*$")

POSTGRES_DRIVER: Final = "postgresql+asyncpg"
SQLITE_DRIVER: Final = "sqlite+aiosqlite"  # tests only (APP_ENV=test)
_SECURE_SSL_MODES: Final = frozenset({"require", "verify-ca", "verify-full"})
MIN_JWT_SECRET_LENGTH: Final = 32


def normalize_database_url(raw: str) -> URL:
    """Parse and normalise a database URL without ever echoing it in error messages.

    - ``postgres://`` / ``postgresql://`` become ``postgresql+asyncpg://``.
    - libpq-style ``sslmode=`` is translated to asyncpg's ``ssl=``.
    - Unfilled ``<placeholder>`` values and unsupported drivers are rejected.
    """
    if "<" in raw or ">" in raw:
        raise ValueError("DATABASE_URL still contains <placeholder> values.")
    try:
        url = make_url(raw)
    except ArgumentError:
        raise ValueError("DATABASE_URL is not a valid database URL.") from None

    if url.drivername in {"postgres", "postgresql"}:
        url = url.set(drivername=POSTGRES_DRIVER)
    if url.drivername not in {POSTGRES_DRIVER, SQLITE_DRIVER}:
        raise ValueError(f"Unsupported database driver. Use '{POSTGRES_DRIVER}://...'.")
    if url.drivername == POSTGRES_DRIVER and not url.host:
        raise ValueError("DATABASE_URL must include a host.")

    query = dict(url.query)
    if "sslmode" in query:
        query.setdefault("ssl", query.pop("sslmode"))
        query.pop("sslmode", None)
        url = url.set(query=query)
    return url


def normalize_origin(value: str) -> str:
    """Validate a browser origin (scheme://host[:port]) and return its canonical form."""
    candidate = value.strip()
    if "*" in candidate:
        raise ValueError("Wildcard origins are not allowed; list each origin explicitly.")
    parsed = urlparse(candidate)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Invalid origin {candidate!r}: expected http(s)://host[:port].")
    if parsed.username or parsed.password:
        raise ValueError(f"Invalid origin {candidate!r}: credentials are not allowed.")
    if parsed.path not in {"", "/"} or parsed.params or parsed.query or parsed.fragment:
        raise ValueError(f"Invalid origin {candidate!r}: must not contain a path or query.")
    return f"{parsed.scheme}://{parsed.netloc}".lower()


class Settings(BaseSettings):
    """Application settings, loaded from environment variables (and optional env files)."""

    model_config = SettingsConfigDict(
        case_sensitive=False,
        extra="ignore",
        env_file_encoding="utf-8",
        # Validation errors must never echo the submitted value (DATABASE_URL has a password).
        hide_input_in_errors=True,
    )

    app_name: str = Field(default="CALLISTO ECHO", min_length=1, max_length=100)
    app_env: AppEnv = "development"
    debug: bool = False
    host: str = Field(default="0.0.0.0", min_length=1, max_length=255)
    port: int = Field(default=8000, ge=1, le=65535)
    log_level: Literal["critical", "error", "warning", "info", "debug", "trace"] = "info"
    api_docs_enabled: bool | None = None
    cors_allow_credentials: bool = False
    api_v1_prefix: str = "/api/v1"
    frontend_url: str = "http://localhost:3000"
    cors_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:3000", "http://127.0.0.1:3000"]
    )

    # --- Database (Phase 2.2) ---
    database_url: SecretStr | None = None
    db_pool_size: int = Field(default=5, ge=1, le=50)
    db_max_overflow: int = Field(default=10, ge=0, le=50)
    db_pool_timeout: float = Field(default=30.0, gt=0, le=300)
    db_connect_timeout: float = Field(default=10.0, gt=0, le=60)
    db_echo: bool = False

    # --- AASF approvals: server-only HMAC key; unset means approvals cannot be granted ---
    approval_signing_key: SecretStr | None = Field(default=None, min_length=32)
    # AISL provenance HMAC keys (env AISL_PROVENANCE_SIGNING_KEY / _PREVIOUS): required in
    # production. ``previous`` stays verify-only so a rotation never invalidates live records.
    aisl_provenance_signing_key: SecretStr | None = None
    aisl_provenance_signing_key_previous: SecretStr | None = None
    # Shared PostgreSQL provenance store (env AISL_PROVENANCE_TTL_SECONDS /
    # AISL_PROVENANCE_MAX_PER_OWNER). Keep the previous signing key at least TTL after a rotation.
    aisl_provenance_ttl_seconds: int = Field(default=86_400, ge=60, le=604_800)
    aisl_provenance_max_per_owner: int = Field(default=10_000, ge=1, le=1_000_000)
    # Production agent transport (mTLS, G6). Disabled by default; when enabled the three file paths
    # are required (fail closed, every environment). Paths only: no secret is read into settings.
    aisl_agent_transport_enabled: bool = False
    aisl_agent_mtls_ca_file: str | None = None
    aisl_agent_mtls_cert_file: str | None = None
    aisl_agent_mtls_key_file: str | None = None
    aisl_agent_mtls_host: str = "127.0.0.1"
    aisl_agent_mtls_port: int = Field(default=8443, ge=1, le=65535)
    aisl_agent_mtls_cert_expiry_warn_days: int = Field(default=14, ge=1, le=365)
    # Razorpay webhook signing secret (env RAZORPAY_WEBHOOK_SECRET). Unset -> the webhook route
    # answers 503 and accepts nothing (fail closed).
    razorpay_webhook_secret: SecretStr | None = None
    # HMAC key for one-time email verification code digests; never shared with clients.
    sensitive_verification_hmac_key: SecretStr | None = None

    # --- Component call timeouts in seconds (owner approved, NOT measured) ---
    # UMCS retrieval reads keep using umcs_retrieval_default_timeout_seconds below.
    # See docs/p2_prompt7/TIMEOUTS.md for which of these are wired to a call path.
    aasf_decision_timeout_seconds: float = Field(default=5.0, gt=0, allow_inf_nan=False)
    aisl_inspection_timeout_seconds: float = Field(default=5.0, gt=0, allow_inf_nan=False)
    umcs_checkpoint_timeout_seconds: float = Field(default=5.0, gt=0, allow_inf_nan=False)
    cims_model_timeout_seconds: float = Field(default=60.0, gt=0, allow_inf_nan=False)
    swire_page_timeout_seconds: float = Field(default=30.0, gt=0, allow_inf_nan=False)
    neia_page_timeout_seconds: float = Field(default=30.0, gt=0, allow_inf_nan=False)
    source_verification_timeout_seconds: float = Field(default=15.0, gt=0, allow_inf_nan=False)
    # No default: must come from the BBPS partner contract.
    bbps_call_timeout_seconds: float | None = Field(default=None, gt=0, allow_inf_nan=False)

    # --- UMCS resource limits ---
    umcs_max_context_ttl_seconds: int = Field(
        default=60 * 60 * 24 * 30, ge=60, le=60 * 60 * 24 * 365
    )
    umcs_max_memories_per_owner: int = Field(default=10_000, ge=1, le=1_000_000)
    umcs_max_contexts_per_owner: int = Field(default=5_000, ge=1, le=1_000_000)
    umcs_max_embeddings_per_owner: int = Field(default=50_000, ge=1, le=5_000_000)

    # --- UMCS Retrieval Settings (Prompt 7) ---
    umcs_retrieval_default_ef_search: int = Field(default=40, ge=10, le=400)
    umcs_retrieval_max_ef_search: int = Field(default=400, ge=40, le=1000)
    umcs_retrieval_default_timeout_seconds: float = Field(default=5.0, gt=0, le=30.0)
    umcs_retrieval_default_min_similarity: float = Field(default=0.0, ge=0.0, le=1.0)
    umcs_retrieval_iterative_scan_enabled: bool = True
    # Owners with MORE ready embeddings than this get the forced-HNSW plan (0 = disabled).
    # 1000 is a provisional value between the measured 100 (exact wins) and 4900 (HNSW wins)
    # rows; confirm it with the local benchmark before relying on it.
    umcs_retrieval_hnsw_owner_cutoff: int = Field(default=1000, ge=0, le=1_000_000)
    # Owner decision (12 Dec 2026): CIMS embedding model is text-embedding-3-small at 1536
    # dimensions; the database enforces dimensions = 1536 (umcs_memory_embeddings CHECK).
    umcs_embedding_model: str = "text-embedding-3-small"
    umcs_embedding_dimensions: int = Field(default=1536, ge=1536, le=1536)
    # Owner decision (12 Dec 2026): Sensitive Vault stays DISABLED until a managed KMS/object
    # store adapter is configured. Enabling the flag alone does not create an adapter.
    umcs_vault_enabled: bool = False

    # --- UMCS Context Assembly (Prompt 8) ---
    # Defaults are conservative; operators MUST pick a verified model before
    # production traffic. Historical Gemini values are UNVERIFIED.
    umcs_context_default_model: str = "default"
    umcs_context_default_budget_tokens: int = Field(default=32_000, ge=1_000, le=2_000_000)
    umcs_context_reserved_system_tokens: int = Field(default=4_000, ge=0, le=200_000)
    umcs_context_reserved_user_tokens: int = Field(default=2_000, ge=0, le=200_000)
    umcs_context_chars_per_token_approx: int = Field(default=4, ge=1, le=16)
    # Hard ceiling on per-request overrides — protects against misconfigured
    # clients asking for more than the model can actually accept.
    umcs_context_max_budget_tokens: int = Field(default=2_000_000, ge=1_000, le=10_000_000)
    # When True, the assembly endpoint refuses to serve requests whose model_id
    # is not marked VERIFIED in the model registry. Default False for MVP.
    umcs_context_require_verified_model: bool = False

    # --- Supabase Auth (Phase 2.3) ---
    # Project URL, e.g. https://<project-ref>.supabase.co (http://127.0.0.1:54321 locally).
    supabase_url: str | None = None
    # anon / publishable key. Public by design, but only ever used server-side here.
    # NEVER put the service-role / secret key in this setting.
    supabase_anon_key: SecretStr | None = None
    # How access tokens are verified: "jwks" (asymmetric signing keys, recommended) or
    # "legacy_secret" (HS256 shared secret).
    supabase_jwt_mode: JwtMode = "jwks"
    supabase_jwt_secret: SecretStr | None = None
    # Defaults: <SUPABASE_URL>/auth/v1 and "authenticated".
    supabase_jwt_issuer: str | None = None
    supabase_jwt_audience: str = Field(default="authenticated", min_length=1, max_length=200)
    # Defaults to <SUPABASE_URL>/auth/v1/.well-known/jwks.json.
    supabase_jwks_url: str | None = None
    supabase_jwks_cache_seconds: float = Field(default=600.0, gt=0, le=86400)
    supabase_http_timeout: float = Field(default=10.0, gt=0, le=60)
    auth_jwt_leeway_seconds: int = Field(default=10, ge=0, le=60)
    # Opt-in: additionally ask Supabase whether the session is still valid on every
    # protected request (detects logout/revocation before the JWT expires).
    auth_verify_session_remote: bool = False

    @field_validator("umcs_retrieval_hnsw_owner_cutoff")
    @classmethod
    def _hnsw_cutoff_zero_or_ten_plus(cls, value: int) -> int:
        if value != 0 and value < 10:
            raise ValueError("umcs_retrieval_hnsw_owner_cutoff must be 0 (disabled) or >= 10")
        return value

    @field_validator("app_env", mode="before")
    @classmethod
    def _normalize_app_env(cls, value: Any) -> Any:
        return value.strip().lower() if isinstance(value, str) else value

    @field_validator("api_v1_prefix")
    @classmethod
    def _validate_prefix(cls, value: str) -> str:
        if not _PREFIX_PATTERN.fullmatch(value):
            raise ValueError("API_V1_PREFIX must start with '/' and must not end with '/'.")
        return value

    @field_validator("frontend_url")
    @classmethod
    def _validate_frontend_url(cls, value: str) -> str:
        return normalize_origin(value)

    @field_validator("database_url")
    @classmethod
    def _validate_database_url(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        raw = value.get_secret_value().strip()
        if not raw:
            return None
        url = normalize_database_url(raw)
        return SecretStr(url.render_as_string(hide_password=False))

    @field_validator("supabase_url", mode="before")
    @classmethod
    def _validate_supabase_url(cls, value: Any) -> Any:
        if value is None or (isinstance(value, str) and not value.strip()):
            return None
        if isinstance(value, str) and ("<" in value or ">" in value):
            raise ValueError("SUPABASE_URL still contains <placeholder> values.")
        return normalize_origin(str(value))

    @field_validator("sensitive_verification_hmac_key", mode="before")
    @classmethod
    def _validate_sensitive_verification_key(cls, value: Any) -> Any:
        if value is None or (isinstance(value, str) and not value.strip()):
            return None
        raw = value.get_secret_value() if isinstance(value, SecretStr) else str(value)
        if len(raw.strip()) < 32:
            raise ValueError("SENSITIVE_VERIFICATION_HMAC_KEY must contain at least 32 characters.")
        return SecretStr(raw.strip())

    @field_validator(
        "aisl_provenance_signing_key", "aisl_provenance_signing_key_previous", mode="before"
    )
    @classmethod
    def _validate_provenance_keys(cls, value: Any) -> Any:
        if value is None or (isinstance(value, str) and not value.strip()):
            return None
        raw = value.get_secret_value() if isinstance(value, SecretStr) else str(value)
        if len(raw.strip().encode("utf-8")) < 32:
            raise ValueError("AISL provenance signing keys must be at least 32 bytes.")
        return SecretStr(raw.strip())

    @field_validator("razorpay_webhook_secret", mode="before")
    @classmethod
    def _blank_webhook_secret_is_unset(cls, value: Any) -> Any:
        if value is None or (isinstance(value, str) and not value.strip()):
            return None
        return value

    @field_validator("supabase_anon_key", "supabase_jwt_secret", mode="after")
    @classmethod
    def _blank_secret_is_unset(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None or not value.get_secret_value().strip():
            return None
        return SecretStr(value.get_secret_value().strip())

    @field_validator("supabase_anon_key", mode="after")
    @classmethod
    def _reject_service_role_key(cls, value: SecretStr | None) -> SecretStr | None:
        # The backend must never hold a key that bypasses Row Level Security.
        if value is not None and looks_like_service_role_key(value.get_secret_value()):
            raise ValueError(
                "SUPABASE_ANON_KEY looks like a service-role/secret key. Use the anon/"
                "publishable key; the service-role key must never be configured here."
            )
        return value

    @field_validator(
        "supabase_jwt_issuer", "supabase_jwks_url", "bbps_call_timeout_seconds", mode="before"
    )
    @classmethod
    def _blank_is_unset(cls, value: Any) -> Any:
        if isinstance(value, str):
            value = value.strip()
            return value or None
        return value

    @field_validator("supabase_jwks_url")
    @classmethod
    def _validate_jwks_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username:
            raise ValueError("SUPABASE_JWKS_URL must be a plain http(s) URL.")
        return value

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _parse_cors_origins(cls, value: Any) -> Any:
        if isinstance(value, str):
            raw = value.strip()
            if raw.startswith("["):
                try:
                    value = json.loads(raw)
                except json.JSONDecodeError as exc:
                    raise ValueError("CORS_ORIGINS looks like JSON but is not valid.") from exc
            else:
                value = raw.split(",")
        if not isinstance(value, list | tuple):
            raise ValueError("CORS_ORIGINS must be a comma-separated string or a list.")
        origins = [normalize_origin(str(item)) for item in value if str(item).strip()]
        return list(dict.fromkeys(origins))

    @model_validator(mode="after")
    def _validate_environment_rules(self) -> Self:
        if self.app_env == "production":
            if self.debug:
                raise ValueError("DEBUG must be false when APP_ENV=production.")
            insecure = [o for o in self.allowed_origins if not o.startswith("https://")]
            if insecure:
                raise ValueError(f"Production origins must use https: {insecure}")
            url = self.database_url_obj
            if url is None:
                raise ValueError("DATABASE_URL is required when APP_ENV=production.")
            if url.drivername != POSTGRES_DRIVER:
                raise ValueError("Production requires a PostgreSQL DATABASE_URL.")
            if url.query.get("ssl") not in _SECURE_SSL_MODES:
                raise ValueError("Production DATABASE_URL must set ssl=require (or stricter).")
            if self.db_echo:
                raise ValueError("DB_ECHO must be false when APP_ENV=production.")
            if self.aisl_provenance_signing_key is None:
                raise ValueError("AISL_PROVENANCE_SIGNING_KEY is required when APP_ENV=production.")
        self._validate_auth_rules()
        if self.aisl_agent_transport_enabled and not (
            self.aisl_agent_mtls_ca_file
            and self.aisl_agent_mtls_cert_file
            and self.aisl_agent_mtls_key_file
        ):
            raise ValueError(
                "AISL_AGENT_MTLS_CA_FILE, _CERT_FILE and _KEY_FILE are required when "
                "AISL_AGENT_TRANSPORT_ENABLED=true."
            )
        if (
            self.database_url_obj is not None
            and self.database_url_obj.drivername == SQLITE_DRIVER
            and self.app_env != "test"
        ):
            raise ValueError("SQLite is only allowed when APP_ENV=test.")
        return self

    def _validate_auth_rules(self) -> None:
        if self.supabase_jwt_mode == "legacy_secret":
            if self.supabase_jwt_secret is not None and (
                len(self.supabase_jwt_secret.get_secret_value()) < MIN_JWT_SECRET_LENGTH
            ):
                raise ValueError(
                    f"SUPABASE_JWT_SECRET must be at least {MIN_JWT_SECRET_LENGTH} characters."
                )
            if self.supabase_url is not None and self.supabase_jwt_secret is None:
                raise ValueError(
                    "SUPABASE_JWT_SECRET is required when SUPABASE_JWT_MODE=legacy_secret."
                )
        if self.app_env == "production":
            if self.supabase_url is not None and not self.supabase_url.startswith("https://"):
                raise ValueError("SUPABASE_URL must use https in production.")
            if self.supabase_jwks_url is not None and not self.supabase_jwks_url.startswith(
                "https://"
            ):
                raise ValueError("SUPABASE_JWKS_URL must use https in production.")

    @property
    def provenance_keyring(self) -> "ProvenanceKeyRing | None":
        """Key ring for AISL provenance, or None when no key is configured (non-production)."""
        from app.aisl.provenance_signing import ProvenanceKeyRing

        if self.aisl_provenance_signing_key is None:
            return None
        previous = self.aisl_provenance_signing_key_previous
        return ProvenanceKeyRing(
            self.aisl_provenance_signing_key.get_secret_value().encode("utf-8"),
            (previous.get_secret_value().encode("utf-8"),) if previous is not None else (),
        )

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def database_url_obj(self) -> URL | None:
        """Parsed database URL (contains the password: never log it)."""
        if self.database_url is None:
            return None
        return make_url(self.database_url.get_secret_value())

    @property
    def database_configured(self) -> bool:
        return self.database_url is not None

    @property
    def database_url_safe(self) -> str | None:
        """Database URL with the password masked, safe for logs."""
        url = self.database_url_obj
        return url.render_as_string(hide_password=True) if url is not None else None

    @property
    def supabase_auth_base_url(self) -> str | None:
        """``<SUPABASE_URL>/auth/v1`` (the GoTrue REST root)."""
        return f"{self.supabase_url}/auth/v1" if self.supabase_url else None

    @property
    def jwt_issuer(self) -> str | None:
        """Expected ``iss`` claim."""
        return self.supabase_jwt_issuer or self.supabase_auth_base_url

    @property
    def jwks_url(self) -> str | None:
        if self.supabase_jwks_url:
            return self.supabase_jwks_url
        base = self.supabase_auth_base_url
        return f"{base}/.well-known/jwks.json" if base else None

    @property
    def auth_configured(self) -> bool:
        """True when access tokens can be verified."""
        if self.jwt_issuer is None:
            return False
        if self.supabase_jwt_mode == "legacy_secret":
            return self.supabase_jwt_secret is not None
        return self.jwks_url is not None

    @property
    def auth_api_configured(self) -> bool:
        """True when signup/login/logout can call the Supabase Auth API."""
        return self.supabase_auth_base_url is not None and self.supabase_anon_key is not None

    @property
    def allowed_origins(self) -> list[str]:
        """CORS_ORIGINS plus FRONTEND_URL, de-duplicated, order preserved."""
        return list(dict.fromkeys([*self.cors_origins, self.frontend_url]))

    @property
    def docs_enabled(self) -> bool:
        """Interactive docs are exposed everywhere except production."""
        if self.api_docs_enabled is not None:
            return self.api_docs_enabled
        return not self.is_production

    @property
    def docs_url(self) -> str | None:
        return "/docs" if self.docs_enabled else None

    @property
    def redoc_url(self) -> str | None:
        return "/redoc" if self.docs_enabled else None

    @property
    def openapi_url(self) -> str | None:
        return f"{self.api_v1_prefix}/openapi.json" if self.docs_enabled else None


def load_settings() -> Settings:
    """Build settings from process env, ``.env`` and ``.env.<APP_ENV>``.

    Precedence (highest first): process environment, ``.env.<APP_ENV>``, ``.env``.
    ``APP_ENV`` is read from the process environment to pick the overlay file.
    """
    env_name = os.getenv("APP_ENV", "development").strip().lower()
    env_files = [BASE_DIR / ".env"]
    if env_name in get_args(AppEnv):
        env_files.append(BASE_DIR / f".env.{env_name}")
    return Settings(_env_file=tuple(env_files))
