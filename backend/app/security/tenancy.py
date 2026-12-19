"""Single place that decides which tenant a verified user belongs to.

There is no tenant claim in the verified token, and the client must never choose a tenant.
Until real multi-tenancy exists, the repository convention applies: one tenant per user
(``tenant_id = str(user_id)``, see ``db.models.user_data`` and ``umcs.extraction``).
Callers use this helper so a future multi-tenant model changes exactly one function.
"""

from app.auth.models import AuthenticatedUser


def derive_tenant_id(user: AuthenticatedUser) -> str:
    """Tenant of a *verified* user. Never derive it from request input or ``user_metadata``."""
    return str(user.id)
