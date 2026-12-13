"""Deterministic payload indicators for common injection and active-content classes.

Findings are risk signals, not authorization. This intentionally does not execute payloads.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from urllib.parse import unquote

from app.aisl.url_security import SecurityVerdict


@dataclass(frozen=True, slots=True)
class PayloadFinding:
    category: str
    severity: str
    evidence_code: str


@dataclass(frozen=True, slots=True)
class PayloadScanResult:
    verdict: SecurityVerdict
    findings: tuple[PayloadFinding, ...]
    reason_code: str


_PATTERNS: tuple[tuple[str, str, str], ...] = (
    ("xss_script_tag", "high", r"<\s*script\b"),
    (
        "xss_event_handler",
        "high",
        r"\bon(?:error|load|click|mouseover|focus)\s*=\s*['\"]?\s*(?:javascript:|[\w$]+\s*\()",
    ),
    ("xss_javascript_uri", "high", r"javascript\s*:"),
    ("sql_union_select", "high", r"\bunion\s+(?:all\s+)?select\b"),
    # Quote/paren/digit-anchored comment terminators and same-value tautologies (or 1=1, 'a'='a');
    # plain prose such as "--" separators or "and x = 5" must not be flagged.
    (
        "sql_comment_or_tautology",
        "medium",
        r"['\")\d]\s*(?:--|#)\s*$|/\*|\b(?:or|and)\s+(['\"]?)(\w+)\1\s*=\s*\1\2(?!\w)",
    ),
    (
        "ssrf_metadata_reference",
        "high",
        r"(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)",
    ),
    (
        "command_injection",
        "high",
        r"(?:;|&&|\|\|)\s*(?:curl|wget|bash|sh|powershell|cmd(?:\.exe)?|nc|python|perl)\b",
    ),
    ("path_traversal", "high", r"\.\.[\\/]|%2e%2e(?:%2f|%5c|[\\/])|\.\.%(?:2f|5c)|%252e%252e"),
    (
        "suspicious_script",
        "medium",
        r"(?:eval\s*\(|new\s+Function\s*\(|atob\s*\(|fromCharCode\s*\()",
    ),
    ("embedded_script_or_iframe", "high", r"<\s*(?:iframe|object|embed)\b"),
    ("dangerous_macro", "high", r"\b(?:autoopen|document_open|workbook_open|vbaproject\.bin)\b"),
    # Linear-time pattern (no unbounded optional prefix: that was a ReDoS vector).
    ("malicious_redirect", "high", r"\b(?:window\.location|location\.href)\s*=(?!=)"),
)


class PayloadSecurityScanner:
    def __init__(self, *, max_chars: int = 1_000_000) -> None:
        if not 1 <= max_chars <= 5_000_000:
            raise ValueError("max_chars must be 1..5,000,000")
        self.max_chars = max_chars
        self.patterns = tuple(
            (name, severity, re.compile(pattern, re.I | re.M))
            for name, severity, pattern in _PATTERNS
        )

    def inspect(self, content: str | bytes) -> PayloadScanResult:
        try:
            text = content.decode("utf-8", "replace") if isinstance(content, bytes) else content
            if not isinstance(text, str) or len(text) > self.max_chars:
                return PayloadScanResult(
                    SecurityVerdict.UNKNOWN, (), "payload_size_or_type_unknown"
                )
            # Scan the raw text and a URL/HTML-entity-decoded view so encoded payloads
            # (%3Cscript%3E, &lt;script&gt;, %2e%2e%2f) cannot slip past literal patterns.
            decoded = html.unescape(unquote(text))
            views = (text,) if decoded == text else (text, decoded)
            findings = tuple(
                PayloadFinding(name, severity, name)
                for name, severity, pattern in self.patterns
                if any(pattern.search(view) for view in views)
            )
            if any(f.severity == "high" for f in findings):
                verdict = SecurityVerdict.MALICIOUS
            elif findings:
                verdict = SecurityVerdict.SUSPICIOUS
            else:
                verdict = SecurityVerdict.CLEAN
            return PayloadScanResult(verdict, findings, "payload_" + verdict.value.lower())
        except Exception:
            return PayloadScanResult(SecurityVerdict.UNKNOWN, (), "payload_scan_failed")
