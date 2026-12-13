"""Fail-closed URL and domain security checks for untrusted external references.

Network reputation, WHOIS/domain-age and redirect fetching are explicit provider ports.
No URL is fetched by default: a deployment must inject a redirect fetcher that enforces
DNS pinning at connect time. This avoids a DNS-rebinding TOCTOU in a generic HTTP client.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import unicodedata
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol
from urllib.parse import SplitResult, urljoin, urlsplit, urlunsplit


class SecurityVerdict(StrEnum):
    CLEAN = "CLEAN"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, slots=True)
class URLFinding:
    code: str
    severity: str = "high"
    evidence: str = ""


@dataclass(frozen=True, slots=True)
class URLScanResult:
    verdict: SecurityVerdict
    findings: tuple[URLFinding, ...] = ()
    final_url: str | None = None
    redirect_chain: tuple[str, ...] = ()
    domain_age_days: int | None = None
    reputation: str = "UNKNOWN"
    reason_code: str = "url_scan_unknown"


class DNSResolver(Protocol):
    async def resolve(self, hostname: str, port: int) -> tuple[str, ...]: ...


class URLReputationProvider(Protocol):
    async def check(self, url: str, hostname: str) -> str: ...  # CLEAN/SUSPICIOUS/MALICIOUS/UNKNOWN
    async def domain_age_days(self, hostname: str) -> int | None: ...


class RedirectFetcher(Protocol):
    async def fetch_redirect(self, url: str, approved_ips: tuple[str, ...]) -> str | None: ...

    """Return Location for a 3xx response; transport MUST connect to approved_ips directly."""


class SystemDNSResolver:
    async def resolve(self, hostname: str, port: int) -> tuple[str, ...]:
        loop = asyncio.get_running_loop()
        rows = await loop.run_in_executor(
            None, socket.getaddrinfo, hostname, port, 0, socket.SOCK_STREAM
        )
        return tuple(dict.fromkeys(str(row[4][0]) for row in rows))


_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.google",
        "metadata.azure.com",
        "instance-data.ec2.internal",
        "metadata.tencentyun.com",
        "metadata.oraclecloud.com",
        "100.100.100.200",
    }
)


def _normalise_host(host: str) -> str:
    return host.rstrip(".").lower()


def _provider_safe_url(parsed: SplitResult) -> str:
    """Strip user-info, query and fragment before any third-party reputation lookup."""
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parsed.port
    netloc = f"{host}:{port}" if port is not None else host
    _ret: str = urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", "", ""))
    return _ret


def _safe_origin(parsed: SplitResult) -> str:
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parsed.port
    netloc = f"{host}:{port}" if port is not None else host
    return f"{parsed.scheme.lower()}://{netloc}"


def _is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return ip.is_global and not (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return False


def _unicode_script(char: str) -> str:
    name = unicodedata.name(char, "")
    for script in (
        "LATIN",
        "CYRILLIC",
        "GREEK",
        "HEBREW",
        "ARABIC",
        "HIRAGANA",
        "KATAKANA",
        "CJK",
        "HANGUL",
        "DEVANAGARI",
    ):
        if script in name:
            return script
    return "OTHER" if char.isalpha() else "COMMON"


def _mixed_script_only(host: str) -> bool:
    for label in host.split("."):
        scripts = {_unicode_script(c) for c in label if c.isalpha()}
        if len(scripts - {"COMMON"}) > 1:
            return True
    return False


def _decoded_idna(host: str) -> str:
    """Decode xn-- labels so mixed-script look-alikes cannot hide behind their punycode form."""
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return host


_NUMERIC_HOST = __import__("re").compile(
    r"(?i)^(?:0x[0-9a-f]*|[0-9]+)(?:\.(?:0x[0-9a-f]*|[0-9]+))*$"
)


def _obfuscated_ip_host(host: str) -> bool:
    """Decimal/octal/hex/short-form IPv4 (e.g. 2130706433, 0x7f.1, 017700000001) that is not
    a canonical dotted quad. Browsers/libc resolve these to internal addresses."""
    if not _NUMERIC_HOST.match(host):
        return False
    try:
        ipaddress.ip_address(host)
        return False  # canonical literal: handled by the normal IP checks
    except ValueError:
        return True


def _homoglyph_or_mixed_script(host: str) -> bool:
    labels = host.split(".")
    for label in labels:
        scripts = {_unicode_script(c) for c in label if c.isalpha()}
        if len(scripts - {"COMMON"}) > 1:
            return True
    # Common visual confusables used in look-alike ASCII domains.
    return any(c in label for label in labels for c in "а е о р с х у і јӏΑΒΕΖΗΙΚΜΝΟΡΤΧΥ")


class URLSecurityScanner:
    def __init__(
        self,
        *,
        resolver: DNSResolver | None = None,
        reputation: URLReputationProvider | None = None,
        redirect_fetcher: RedirectFetcher | None = None,
        max_redirects: int = 5,
        dns_timeout_seconds: float = 2.0,
        reputation_timeout_seconds: float = 3.0,
    ) -> None:
        if not 0 <= max_redirects <= 10:
            raise ValueError("max_redirects must be 0..10")
        self.resolver = resolver or SystemDNSResolver()
        self.reputation = reputation
        self.redirect_fetcher = redirect_fetcher
        self.max_redirects = max_redirects
        self.dns_timeout_seconds = dns_timeout_seconds
        self.reputation_timeout_seconds = reputation_timeout_seconds

    async def inspect(self, value: str) -> URLScanResult:
        findings: list[URLFinding] = []
        try:
            parsed = urlsplit(value)
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
                return URLScanResult(
                    SecurityVerdict.MALICIOUS,
                    (URLFinding("unsupported_url_scheme"),),
                    reason_code="unsupported_url_scheme",
                )
            if parsed.username is not None or parsed.password is not None:
                return URLScanResult(
                    SecurityVerdict.MALICIOUS,
                    (URLFinding("url_userinfo_obfuscation"),),
                    reason_code="url_userinfo_obfuscation",
                )
            if len(value) > 4096 or any(ord(c) < 0x20 for c in value):
                return URLScanResult(
                    SecurityVerdict.MALICIOUS,
                    (URLFinding("url_length_or_control_character"),),
                    reason_code="invalid_url",
                )
            current = value
            chain: list[str] = []
            age: int | None = None
            reputation = "UNKNOWN"
            unknown_required = False
            for hop in range(self.max_redirects + 1):
                if len(current) > 4096 or any(ord(c) < 0x20 for c in current):
                    findings.append(URLFinding("redirect_url_length_or_control_character"))
                    break
                p = urlsplit(current)
                if p.scheme.lower() not in {"http", "https"} or not p.hostname:
                    findings.append(URLFinding("redirect_to_unsupported_scheme"))
                    break
                if p.username is not None or p.password is not None:
                    findings.append(URLFinding("redirect_url_userinfo"))
                    break
                host = _normalise_host(p.hostname or "")
                if not host or host in _METADATA_HOSTS or host.endswith(".internal"):
                    findings.append(URLFinding("cloud_metadata_or_internal_hostname"))
                    break
                if "xn--" in host:
                    findings.append(URLFinding("punycode_hostname", "medium", host[:255]))
                if _homoglyph_or_mixed_script(host) or (
                    "xn--" in host and _mixed_script_only(_decoded_idna(host))
                ):
                    findings.append(URLFinding("homoglyph_or_mixed_script_domain"))
                if _obfuscated_ip_host(host):
                    findings.append(URLFinding("obfuscated_ip_address_host"))
                    break
                try:
                    ascii_host = host.encode("idna").decode("ascii").lower()
                except UnicodeError:
                    findings.append(URLFinding("invalid_idna_hostname"))
                    break
                try:
                    ipaddress.ip_address(ascii_host)
                    addresses: tuple[str, ...] = (ascii_host,)
                except ValueError:
                    try:
                        port = p.port or (443 if p.scheme == "https" else 80)
                        addresses = await asyncio.wait_for(
                            self.resolver.resolve(ascii_host, port), self.dns_timeout_seconds
                        )
                    except Exception:
                        unknown_required = True
                        findings.append(URLFinding("dns_resolution_failed", "medium"))
                        break
                if not addresses:
                    unknown_required = True
                    findings.append(URLFinding("dns_empty_answer", "medium"))
                    break
                if any(not _is_public_ip(item) for item in addresses):
                    findings.append(URLFinding("private_or_non_global_ip_resolution"))
                    break
                if self.reputation is None:
                    unknown_required = True
                    findings.append(URLFinding("url_reputation_provider_unavailable", "medium"))
                else:
                    try:
                        reputation = str(
                            await asyncio.wait_for(
                                self.reputation.check(_provider_safe_url(p), ascii_host),
                                self.reputation_timeout_seconds,
                            )
                        ).upper()
                        if reputation == "MALICIOUS":
                            findings.append(URLFinding("malicious_url_reputation"))
                            break
                        if reputation not in {"CLEAN", "SUSPICIOUS", "MALICIOUS", "UNKNOWN"}:
                            reputation = "UNKNOWN"
                        if reputation == "UNKNOWN":
                            unknown_required = True
                        if reputation in {"SUSPICIOUS", "UNKNOWN"}:
                            findings.append(
                                URLFinding("url_reputation_" + reputation.lower(), "medium")
                            )
                    except Exception:
                        reputation = "UNKNOWN"
                        unknown_required = True
                        findings.append(URLFinding("url_reputation_check_failed", "medium"))
                if self.reputation is None and age is None:
                    unknown_required = True
                    findings.append(URLFinding("domain_age_provider_unavailable", "low"))
                hop_age = None
                if self.reputation is not None:
                    try:
                        hop_age = await asyncio.wait_for(
                            self.reputation.domain_age_days(ascii_host),
                            self.reputation_timeout_seconds,
                        )
                        age = hop_age
                        if hop_age is not None and hop_age < 30:
                            findings.append(URLFinding("newly_registered_domain", "medium"))
                    except Exception:
                        unknown_required = True
                        findings.append(URLFinding("domain_age_unavailable", "low"))
                    if hop_age is None:
                        unknown_required = True
                chain.append(_safe_origin(p))
                if self.redirect_fetcher is None:
                    unknown_required = True
                    if hop == 0:
                        findings.append(
                            URLFinding("redirect_inspection_provider_unavailable", "medium")
                        )
                    break
                try:
                    location = await asyncio.wait_for(
                        self.redirect_fetcher.fetch_redirect(current, tuple(addresses)),
                        self.dns_timeout_seconds + 3,
                    )
                except Exception:
                    unknown_required = True
                    findings.append(URLFinding("redirect_inspection_failed", "medium"))
                    break
                if not location:
                    break
                if hop == self.max_redirects:
                    findings.append(URLFinding("redirect_chain_limit_exceeded"))
                    break
                current = urljoin(current, location)
            malicious = any(f.severity == "high" for f in findings)
            suspicious = bool(findings)
            verdict = (
                SecurityVerdict.MALICIOUS
                if malicious
                else SecurityVerdict.UNKNOWN
                if unknown_required
                else SecurityVerdict.SUSPICIOUS
                if suspicious
                else SecurityVerdict.CLEAN
                if self.reputation is not None
                and reputation == "CLEAN"
                and self.redirect_fetcher is not None
                else SecurityVerdict.UNKNOWN
            )
            final_parsed = urlsplit(current)
            return URLScanResult(
                verdict,
                tuple(findings),
                _safe_origin(final_parsed),
                tuple(chain),
                age,
                reputation,
                "url_" + verdict.value.lower(),
            )
        except (ValueError, UnicodeError):
            return URLScanResult(
                SecurityVerdict.MALICIOUS,
                (URLFinding("malformed_url"),),
                reason_code="malformed_url",
            )
