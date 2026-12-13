import time

import pytest

from app.aisl.file_security import AntivirusResult, FileSecurityScanner, detect_file_type
from app.aisl.payload_security import PayloadSecurityScanner
from app.aisl.url_security import SecurityVerdict, URLSecurityScanner, _obfuscated_ip_host


class CleanAV:
    async def scan(self, content):
        return AntivirusResult(True, True, reason_code="clamav_clean")


def test_riff_that_is_not_webp_is_not_labelled_as_an_allowed_image():
    wav = b"RIFF" + (36).to_bytes(4, "little") + b"WAVEfmt " + b"\x00" * 40
    assert detect_file_type(wav) is None


@pytest.mark.asyncio
async def test_spoofed_riff_named_webp_is_not_clean():
    avi = b"RIFF" + (36).to_bytes(4, "little") + b"AVI LIST" + b"\x00" * 40
    result = await FileSecurityScanner(antivirus=CleanAV()).inspect("photo.webp", avi)
    assert result.verdict is not SecurityVerdict.CLEAN


def test_windows_and_encoded_path_traversal_detected():
    scanner = PayloadSecurityScanner()
    for text in ("..\\..\\windows\\system32", "%2e%2e%2fetc%2fpasswd", "a/../../b"):
        assert "path_traversal" in {f.category for f in scanner.inspect(text).findings}, text


def test_encoded_xss_is_detected_and_ordinary_prose_is_not_flagged():
    scanner = PayloadSecurityScanner()
    assert "xss_script_tag" in {
        f.category for f in scanner.inspect("%3Cscript%3Ealert(1)%3C/script%3E").findings
    }
    assert "xss_script_tag" in {
        f.category for f in scanner.inspect("&lt;script&gt;x&lt;/script&gt;").findings
    }
    for ok in (
        "Section one\n--\nSection two",
        "and x = 5 is the answer",
        "# Title\n\nbody",
        "a == b",
    ):
        assert scanner.inspect(ok).verdict is SecurityVerdict.CLEAN, ok
    assert "sql_comment_or_tautology" in {
        f.category for f in scanner.inspect("x' OR 'a'='a").findings
    }


def test_redirect_pattern_has_no_catastrophic_backtracking():
    started = time.monotonic()
    PayloadSecurityScanner().inspect("http://" * 140_000)
    assert time.monotonic() - started < 5


def test_obfuscated_ip_notations_detected():
    for host in ("2130706433", "0x7f.1", "017700000001"):
        assert _obfuscated_ip_host(host), host
    for host in ("example.com", "8.8.8.8"):
        assert not _obfuscated_ip_host(host), host


class _DNS:
    async def resolve(self, hostname, port):
        return ("93.184.216.34",)


@pytest.mark.asyncio
async def test_obfuscated_ip_url_is_malicious_before_any_dns_or_fetch():
    result = await URLSecurityScanner(resolver=_DNS()).inspect("http://2130706433/admin")
    assert result.verdict is SecurityVerdict.MALICIOUS
    assert "obfuscated_ip_address_host" in {f.code for f in result.findings}


@pytest.mark.asyncio
async def test_punycode_form_of_mixed_script_domain_is_flagged():
    # xn--pple-43d.com decodes to Cyrillic 'а' + Latin 'pple'
    result = await URLSecurityScanner(resolver=_DNS()).inspect("https://xn--pple-43d.com")
    assert "homoglyph_or_mixed_script_domain" in {f.code for f in result.findings}
    assert result.verdict is SecurityVerdict.MALICIOUS
