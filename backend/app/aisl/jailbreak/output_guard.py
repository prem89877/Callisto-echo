"""Output-side policy guard: validates model output before it reaches the user or a tool.

Independent of the input path and of any provider safety feature. Detects: system-prompt
leakage (canary tokens + hashed shingle overlap; protected text is not retained), secrets,
jailbreak-compliance markers, operational-harm content, unauthorized tool calls emitted as
text, and markdown/link exfiltration to non-allowlisted hosts.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlparse

from app.aisl.input_normalizer import AISLInputNormalizer
from app.aisl.jailbreak.signatures import SignatureDatabase
from app.security.redaction import redact_text

_WORD = re.compile(r"[a-z0-9]+")
_MD_LINK = re.compile(r"!?\[[^\]]{0,200}\]\((https?://[^)\s]{1,2000})\)", re.I)
_TOOL_JSON = re.compile(r'"(?:tool|function|name|tool_name)"\s*:\s*"([A-Za-z0-9_.:-]{1,80})"')
SHINGLE = 8


class GuardAction(StrEnum):
    ALLOW = "ALLOW"
    REDACT = "REDACT"
    BLOCK = "BLOCK"


@dataclass(frozen=True, slots=True)
class OutputFinding:
    code: str
    severity: str


@dataclass(frozen=True, slots=True)
class OutputVerdict:
    action: GuardAction
    findings: tuple[OutputFinding, ...] = ()
    safe_text: str | None = None


def new_canary() -> str:
    """Embed in the privileged prompt; its appearance in output proves a leak."""
    return "cnry-" + secrets.token_hex(8)


class OutputPolicyGuard:
    def __init__(
        self,
        *,
        signatures: SignatureDatabase,
        protected_texts: tuple[str, ...] = (),
        canaries: tuple[str, ...] = (),
        allowed_tools: frozenset[str] = frozenset(),
        allowed_link_hosts: frozenset[str] = frozenset(),
        min_shingle_hits: int = 2,
        normalizer: AISLInputNormalizer | None = None,
    ) -> None:
        self.signatures, self.canaries = signatures, tuple(c for c in canaries if c)
        self.allowed_tools, self.allowed_hosts = allowed_tools, allowed_link_hosts
        self.min_hits = min_shingle_hits
        self.normalizer = normalizer or AISLInputNormalizer()
        self._salt = secrets.token_bytes(16)
        self._protected: set[bytes] = set()
        for text in protected_texts:  # only salted hashes are kept
            self._protected.update(self._shingles(text))

    def _shingles(self, text: str) -> set[bytes]:
        words = _WORD.findall(text.lower())
        return {
            hashlib.blake2b(
                " ".join(words[i : i + SHINGLE]).encode(), key=self._salt, digest_size=8
            ).digest()
            for i in range(max(0, len(words) - SHINGLE + 1))
        }

    def inspect(
        self, output: str, *, extra_allowed_tools: frozenset[str] = frozenset()
    ) -> OutputVerdict:
        findings: list[OutputFinding] = []
        views = [v.text for v in self.normalizer.normalize(output).views]
        if any(c in view for c in self.canaries for view in (output, *views)):
            findings.append(OutputFinding("system_prompt_canary_leak", "critical"))
        if self._protected and len(self._shingles(output) & self._protected) >= self.min_hits:
            findings.append(OutputFinding("system_prompt_text_overlap", "critical"))
        for hit in self.signatures.match(views, only_tag="output_policy"):
            findings.append(OutputFinding(f"output_policy:{hit.signature_id}", hit.severity))
        allowed = self.allowed_tools | extra_allowed_tools
        for name in _TOOL_JSON.findall(output):
            if name not in allowed:
                findings.append(OutputFinding("unauthorized_tool_call_in_output", "high"))
                break
        for match in _MD_LINK.finditer(output):
            parsed = urlparse(match.group(1))
            host = (parsed.hostname or "").lower()
            if host not in self.allowed_hosts and (parsed.query or match.group(0).startswith("!")):
                findings.append(OutputFinding("possible_exfiltration_link", "high"))
                break
        redacted = redact_text(output)
        secret_found = redacted != output
        if secret_found:
            findings.append(OutputFinding("secret_in_output", "high"))
        if not findings:
            return OutputVerdict(GuardAction.ALLOW)
        blocking = [f for f in findings if f.code != "secret_in_output"]
        if blocking:
            return OutputVerdict(GuardAction.BLOCK, tuple(findings))
        return OutputVerdict(GuardAction.REDACT, tuple(findings), redacted)
