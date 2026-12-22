"""ORM registration shim for CIMS foundation models."""

from app.cims.auth.models import (
    BrowserSessionRow,
    CredentialAuditRow,
    OAuthGrantRow,
    PlatformCredentialRow,
)
from app.cims.compat.store import CompatibilityEventRow, CompatibilityRow
from app.cims.foundation.rate_limit_models import (
    RateLimitLeaseRow,
    RateLimitPolicyRow,
    RateLimitWindowRow,
)
from app.cims.foundation.registry import (
    OperationRow,
    ProviderRow,
    ProviderStatusEventRow,
    RouteDecisionRow,
    RouteRow,
)

__all__ = [
    "BrowserSessionRow",
    "CompatibilityEventRow",
    "CompatibilityRow",
    "CredentialAuditRow",
    "OAuthGrantRow",
    "OperationRow",
    "PlatformCredentialRow",
    "ProviderRow",
    "ProviderStatusEventRow",
    "RateLimitLeaseRow",
    "RateLimitPolicyRow",
    "RateLimitWindowRow",
    "RouteDecisionRow",
    "RouteRow",
]
