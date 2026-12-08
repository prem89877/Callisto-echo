"""Allow-list for operations that would need elevated (RLS-bypassing) database access.

Policy for this phase: the backend never holds the Supabase service-role key (the config
rejects it) and runs every user request as the ``authenticated`` database role. The
allow-list is therefore EMPTY. Adding an entry is a deliberate code change that must be
reviewed, tested and audited. Standard library only.
"""

from typing import Final

ALLOWED_PRIVILEGED_OPERATIONS: Final[frozenset[str]] = frozenset()


class PrivilegedOperationNotAllowedError(Exception):
    """Raised when code asks for elevated access that is not allow-listed."""


def require_privileged_operation(name: str) -> None:
    if name not in ALLOWED_PRIVILEGED_OPERATIONS:
        raise PrivilegedOperationNotAllowedError(
            f"Privileged operation {name!r} is not allow-listed."
        )
