"""Model registry.

Import every ORM model module here so ``Base.metadata`` is complete whenever this
package is imported (Alembic's ``env.py`` does so).
"""

from app.db.models import (  # noqa: F401
    aasf, aisl, aisl_policy_audit, aisl_quarantine, aisl_tool_execution, ledger, notification_security, security, user_data, aisl_security_monitoring,
)
from app.db.models import aisl_supply_chain, aisl_policy_management  # noqa: F401

from app.umcs import models as umcs  # noqa: F401  (register UMCS tables)
