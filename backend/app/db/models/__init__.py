"""Model registry.

Import every ORM model module here so ``Base.metadata`` is complete whenever this
package is imported (Alembic's ``env.py`` does so).
"""

from app.db.models import (  # noqa: F401  # noqa: F401
    aasf,
    aisl,
    aisl_policy_audit,
    aisl_policy_management,
    aisl_quarantine,
    aisl_security_monitoring,
    aisl_supply_chain,
    aisl_tool_execution,
    cims_foundation,
    cims_provider_metadata,
    cims_registry,
    cims_webhooks_usage,
    ledger,
    neia_capability_review,
    notification_security,
    security,
    user_data,
)
from app.tome import models as tome  # noqa: F401  (register TOME tables)
from app.umcs import models as umcs  # noqa: F401  (register UMCS tables)
