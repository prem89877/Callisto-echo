"""Model registry.

Import every ORM model module here so ``Base.metadata`` is complete whenever this
package is imported (Alembic's ``env.py`` does so).
"""

from app.db.models import aasf, ledger, notification_security, security, user_data  # noqa: F401
