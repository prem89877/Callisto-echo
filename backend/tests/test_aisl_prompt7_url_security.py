import pytest
from app.aisl.url_security import URLSecurityScanner, SecurityVerdict


class DNS:
    def __init__(self, addresses=("93.184.216.34",)):
        self.addresses = addresses
    async def resolve(self, hostname, port):
        return self.addresses


class Reputation:
    def __init__(self, verdict="CLEAN", age=1000):
        self.verdict, self.age = verdict, age
    async def check(self, url, hostname):
        return self.verdict
    async def domain_age_days(self, hostname):
        return self.age


class Redirects:
    def __init__(self, locations=()):
        self.locations = list(locations)
        self.calls = []
    async def fetch_redirect(self, url, approved_ips):
        self.calls.append((url, approved_ips))
        return self.locations.pop(0) if self.locations else None


@pytest.mark.asyncio
async def test_private_ip_and_cloud_metadata_are_blocked_before_fetch():
    scanner = URLSecurityScanner(resolver=DNS(("127.0.0.1",)),
                                 reputation=Reputation(), redirect_fetcher=Redirects())
    result = await scanner.inspect("https://example.com/a")
    assert result.verdict is SecurityVerdict.MALICIOUS
    assert "private_or_non_global_ip_resolution" in {f.code for f in result.findings}

    result = await scanner.inspect("http://169.254.169.254/latest/meta-data/")
    assert result.verdict is SecurityVerdict.MALICIOUS


@pytest.mark.asyncio
async def test_metadata_hostname_is_blocked_and_no_redirect_fetch_occurs():
    fetcher = Redirects()
    result = await URLSecurityScanner(resolver=DNS(), reputation=Reputation(),
                                      redirect_fetcher=fetcher).inspect(
                                          "http://metadata.google.internal/computeMetadata")
    assert result.verdict is SecurityVerdict.MALICIOUS
    assert fetcher.calls == []


@pytest.mark.asyncio
async def test_malicious_reputation_blocks_and_redirect_chain_revalidates_dns():
    scanner = URLSecurityScanner(resolver=DNS(), reputation=Reputation("MALICIOUS"),
                                 redirect_fetcher=Redirects())
    assert (await scanner.inspect("https://bad.example")).verdict is SecurityVerdict.MALICIOUS

    redirects = Redirects(("http://127.0.0.1/admin",))
    scanner = URLSecurityScanner(resolver=DNS(), reputation=Reputation(),
                                 redirect_fetcher=redirects)
    result = await scanner.inspect("https://good.example")
    assert result.verdict is SecurityVerdict.MALICIOUS
    assert len(redirects.calls) == 1


@pytest.mark.asyncio
async def test_punycode_new_domain_and_missing_providers_fail_closed():
    result = await URLSecurityScanner(resolver=DNS(), reputation=Reputation(age=2),
                                      redirect_fetcher=Redirects()).inspect(
                                          "https://xn--e1afmkfd.example")
    codes = {f.code for f in result.findings}
    assert "punycode_hostname" in codes
    assert "newly_registered_domain" in codes
    assert result.verdict is SecurityVerdict.SUSPICIOUS

    result = await URLSecurityScanner(resolver=DNS()).inspect("https://example.com")
    assert result.verdict is SecurityVerdict.UNKNOWN
    assert "url_reputation_provider_unavailable" in {f.code for f in result.findings}


@pytest.mark.asyncio
async def test_dns_failure_and_redirect_limit_fail_closed():
    class BrokenDNS:
        async def resolve(self, hostname, port):
            raise OSError("dns failed")
    result = await URLSecurityScanner(resolver=BrokenDNS(), reputation=Reputation(),
                                      redirect_fetcher=Redirects()).inspect("https://example.com")
    assert result.verdict is SecurityVerdict.UNKNOWN

    result = await URLSecurityScanner(resolver=DNS(), reputation=Reputation(),
                                      redirect_fetcher=Redirects(("/1", "/2")),
                                      max_redirects=1).inspect("https://example.com")
    assert "redirect_chain_limit_exceeded" in {f.code for f in result.findings}

@pytest.mark.asyncio
async def test_unicode_mixed_script_homoglyph_and_ipv6_local_are_flagged():
    result = await URLSecurityScanner(resolver=DNS(), reputation=Reputation(),
                                      redirect_fetcher=Redirects()).inspect(
                                          "https://раypal.example")
    assert "homoglyph_or_mixed_script_domain" in {f.code for f in result.findings}
    result = await URLSecurityScanner(resolver=DNS(("::1",)), reputation=Reputation(),
                                      redirect_fetcher=Redirects()).inspect("https://example.com")
    assert result.verdict is SecurityVerdict.MALICIOUS

@pytest.mark.asyncio
async def test_reputation_provider_receives_no_userinfo_query_or_fragment():
    class CaptureReputation(Reputation):
        def __init__(self):
            super().__init__()
            self.seen = None
        async def check(self, url, hostname):
            self.seen = url
            return "CLEAN"
    provider = CaptureReputation()
    result = await URLSecurityScanner(resolver=DNS(), reputation=provider,
                                      redirect_fetcher=Redirects()).inspect(
                                          "https://example.com/path?token=secret#fragment")
    assert provider.seen == "https://example.com/path"
    assert "secret" not in provider.seen
    assert result.verdict is SecurityVerdict.CLEAN
