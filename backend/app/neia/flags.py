"""NEIA dev flags are refused in production (Integration, Step 5).

The TypeScript child reads these from its spawn environment:

* ``NEIA_REQUIRE_CAPABILITIES=0``     drops the CIMS capability gate
* ``NEIA_ALLOW_LEGACY_APPROVALS=1``   replaces AASF with ``approve(summary)``
* ``NEIA_NO_SANDBOX=1``               starts Chrome without its sandbox (CI containers only)
* ``NEIA_ALLOW_PRIVATE_HOSTS=1``      lets pages reach private/intranet hosts (tests only)

``NEIABridge`` starts the child with ``{**os.environ, **env}``, so BOTH sources are checked and
a flag in either one is enough to refuse. That is stricter than the child (an ``env`` entry that
overrides ``os.environ`` is not trusted either).

Only flag NAMES go into the error, never values. This module imports nothing heavy, so it can
run at application startup.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping
from typing import Final

_LOG = logging.getLogger(__name__)

# name -> values the child (or a typo of them) reads as "unsafe". Compared after strip/lower.
_UNSAFE: Final[Mapping[str, frozenset[str]]] = {
    "NEIA_REQUIRE_CAPABILITIES": frozenset({"0", "false", "no", "off"}),
    "NEIA_ALLOW_LEGACY_APPROVALS": frozenset({"1", "true", "yes", "on"}),
    "NEIA_NO_SANDBOX": frozenset({"1", "true", "yes", "on"}),
    "NEIA_ALLOW_PRIVATE_HOSTS": frozenset({"1", "true", "yes", "on"}),
}


class NEIAUnsafeFlagsError(RuntimeError):
    """Production refused to start because a dev flag is set. ``flags`` holds names only."""

    code = "NEIA_UNSAFE_DEV_FLAG"

    def __init__(self, flags: tuple[str, ...]) -> None:
        super().__init__(f"{self.code}: {', '.join(flags)}")
        self.flags = flags


def unsafe_flags(*sources: Mapping[str, str] | None) -> tuple[str, ...]:
    """Names of dev flags that any source sets to an unsafe value (sorted, no values)."""
    found: set[str] = set()
    for source in sources:
        for name, unsafe_values in _UNSAFE.items():
            value = (source or {}).get(name)
            if value is not None and value.strip().lower() in unsafe_values:
                found.add(name)
    return tuple(sorted(found))


def assert_safe_neia_flags(
    *,
    production: bool,
    env: Mapping[str, str] | None = None,
    process_env: Mapping[str, str] | None = None,
) -> None:
    """Raise ``NEIAUnsafeFlagsError`` in production when a dev flag is set.

    ``env`` is what is passed to ``NEIABridge(env=...)``; ``process_env`` defaults to
    ``os.environ``. Outside production the flags are allowed, with a warning.
    """
    flags = unsafe_flags(os.environ if process_env is None else process_env, env)
    if not flags:
        return
    if production:
        raise NEIAUnsafeFlagsError(flags)
    _LOG.warning("NEIA dev flags are set (not production): %s", ", ".join(flags))
