"""Model registry.

Import every ORM model module here so ``Base.metadata`` is complete whenever this
package is imported (Alembic's ``env.py`` does so).
"""

from app.db.models import user_data  # noqa: F401
from app.db.models import aasf  # noqa: F401
from app.db.models import ledger  # noqa: F401
from app.db.models import security  # noqa: F401

from app.db.models import notification_security  # noqa: F401
