"""SSRF protection for configurable provider URLs. Standard library only."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit

_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")

Resolver = Callable[[str, int], Awaitable[list[str]]]


class UnsafeUrl(ValueError):
    """Carries a reason code only; URLs may hold secrets."""


def _public_ip(value: str) -> bool:
    address = ipaddress.ip_address(value.split("%")[0])
    mapped = getattr(address, "ipv4_mapped", None)
    address = mapped or address
    return address.is_global and not address.is_multicast


def check_public_url(url: str, *, allowed_hosts: frozenset[str] | None = None) -> str:
    """Static check of an https URL. Returns the normalized host. Does no DNS lookup."""
    if not isinstance(url, str) or "\\" in url:
        raise UnsafeUrl("malformed_url")
    if any(c.isspace() or not c.isprintable() for c in url):
        raise UnsafeUrl("malformed_url")
    try:
        parsed = urlsplit(url)
        _ = parsed.port  # raises on an invalid port
    except ValueError:
        raise UnsafeUrl("malformed_url") from None
    if parsed.scheme != "https":
        raise UnsafeUrl("https_required")
    if parsed.username is not None or parsed.password is not None:
        raise UnsafeUrl("credentials_in_url")
    host = (parsed.hostname or "").rstrip(".")
    if not host or "%" in host or not host.isascii():
        raise UnsafeUrl("invalid_host")
    try:
        literal = _public_ip(host)
    except ValueError:
        labels = host.split(".")
        # A numeric or hex last label is an obfuscated IP (127.1, 0x7f.0.0.1).
        if len(labels) < 2 or labels[-1].isdigit() or labels[-1].startswith("0x"):
            raise UnsafeUrl("non_public_host") from None
        if host == "localhost" or host.endswith(_BLOCKED_SUFFIXES):
            raise UnsafeUrl("non_public_host") from None
    else:
        if not literal:
            raise UnsafeUrl("non_public_host")
    if allowed_hosts is not None and host not in allowed_hosts:
        raise UnsafeUrl("host_not_allowed")
    return host


async def _system_resolver(host: str, port: int) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


async def check_resolved_url(
    url: str,
    *,
    allowed_hosts: frozenset[str] | None = None,
    resolver: Resolver = _system_resolver,
    timeout: float = 5.0,
) -> tuple[str, ...]:
    """Static check plus DNS: every address must be public. Fails closed.

    The caller must connect to a returned address (or use an egress proxy);
    resolving again at connect time re-opens DNS rebinding.
    """
    host = check_public_url(url, allowed_hosts=allowed_hosts)
    try:
        addresses = await asyncio.wait_for(resolver(host, urlsplit(url).port or 443), timeout)
        if not addresses or not all(_public_ip(a) for a in addresses):
            raise UnsafeUrl("non_public_address")
    except UnsafeUrl:
        raise
    except Exception:
        raise UnsafeUrl("resolution_failed") from None
    return tuple(addresses)
