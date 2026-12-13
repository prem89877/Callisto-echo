"""Deterministic AISL validation for model outputs before downstream use."""

from __future__ import annotations

import html
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, ValidationError

from app.aisl.sensitive_data import ScanStatus, SensitiveDataDetector


class StrictOutputModel(BaseModel):
    """Base class for strict structured LLM output contracts."""

    model_config = ConfigDict(extra="forbid", strict=True)


@dataclass(frozen=True, slots=True)
class OutputValidationResult:
    valid: bool
    value: Any | None
    errors: tuple[str, ...]
    sanitized_text: str | None = None
    retry_allowed: bool = False
    safe_fallback: Any | None = None


class _AllowlistHTML(HTMLParser):
    ALLOWED_TAGS = {
        "p",
        "br",
        "strong",
        "b",
        "em",
        "i",
        "ul",
        "ol",
        "li",
        "code",
        "pre",
        "blockquote",
    }
    VOID_TAGS = {"br"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in self.ALLOWED_TAGS:
            self.parts.append(f"<{tag}>")

    def handle_endtag(self, tag: str) -> None:
        if tag in self.ALLOWED_TAGS and tag not in self.VOID_TAGS:
            self.parts.append(f"</{tag}>")

    def handle_data(self, data: str) -> None:
        self.parts.append(html.escape(data, quote=False))

    def handle_entityref(self, name: str) -> None:
        self.parts.append(html.escape(html.unescape(f"&{name};"), quote=False))

    def handle_charref(self, name: str) -> None:
        self.parts.append(html.escape(html.unescape(f"&#{name};"), quote=False))


_SCRIPT_SCHEME_RE = re.compile(r"(?i)(?<![a-z0-9])(?:javascript|vbscript)\s*:")
_OTHER_SCHEME_RE = re.compile(
    r"(?i)(?<![a-z0-9])(?:data\s*:\s*[a-z0-9.+-]+/[a-z0-9.+-]+|file\s*:\s*/|(?:ftp|gopher)\s*:\s*//)"
)


def has_unsafe_url_scheme(text: str) -> bool:
    """Detect javascript:/vbscript:/data:<mime>/file:/ftp: schemes, including control-character
    obfuscation (browsers ignore tabs/newlines inside a scheme). Plain prose such as
    "metadata: ok" or "Profile: x" is not flagged."""
    if not isinstance(text, str):
        return False
    compact = re.sub(r"[\x00-\x20\u200b-\u200d\u2060\ufeff]+", "", text)
    return bool(
        _SCRIPT_SCHEME_RE.search(text)
        or _SCRIPT_SCHEME_RE.search(compact)
        or _OTHER_SCHEME_RE.search(text)
        or _OTHER_SCHEME_RE.search(compact)
    )


def sanitize_html_markdown(value: str) -> str:
    if not isinstance(value, str):
        raise TypeError("output text must be a string")
    parser = _AllowlistHTML()
    parser.feed(value)
    parser.close()
    return "".join(parser.parts)


def validate_url(value: str, *, allowed_domains: frozenset[str] = frozenset()) -> bool:
    """Only HTTPS URLs; reject credentials, IP literals, local names and unsafe schemes."""
    if not isinstance(value, str) or len(value) > 2048:
        return False
    try:
        parsed = urlsplit(value)
        host = (parsed.hostname or "").rstrip(".").lower()
        if (
            parsed.scheme.lower() != "https"
            or not host
            or parsed.username
            or parsed.password
            or any(ord(char) < 32 for char in value)
            or "\\" in value
        ):
            return False
        if host in {"localhost", "localhost.localdomain"} or "." not in host:
            return False
        # Reject IP literals (including malformed numeric IPv4 and IPv6) and invalid IDNA.
        try:
            import ipaddress

            ipaddress.ip_address(host)
            return False
        except ValueError:
            if re.fullmatch(r"[0-9.]+", host) or ":" in host:
                return False
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return False
        if parsed.port not in (None, 443):
            return False
        normalized_domains = set()
        for domain in allowed_domains:
            try:
                normalized_domains.add(domain.rstrip(".").lower().encode("idna").decode("ascii"))
            except UnicodeError:
                return False
        if normalized_domains and not any(
            host == domain or host.endswith("." + domain) for domain in normalized_domains
        ):
            return False
        return True
    except ValueError:
        return False


def validate_package_reference(name: str, approved_packages: frozenset[str]) -> bool:
    """Exact package allowlist; never trust model-suggested package names."""
    return bool(
        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name)
        and name.lower() in {item.lower() for item in approved_packages}
    )


def validate_generated_code_references(code: str, approved_packages: frozenset[str]) -> bool:
    """Reject dynamic install commands and imports outside the exact package allowlist."""
    if not isinstance(code, str) or len(code) > 200_000:
        return False
    patterns = (
        r"(?im)^\s*(?:pip|pip3)\s+install\s+([^\s;|&]+)",
        r"(?im)^\s*npm\s+(?:install|i)\s+([^\s;|&]+)",
        r"(?im)^\s*(?:curl|wget)\s+",
        r"(?im)^\s*(?:eval|exec)\s*\(",
    )
    for pattern in patterns[:2]:
        for match in re.finditer(pattern, code):
            if not validate_package_reference(match.group(1), approved_packages):
                return False
    dangerous_execution = (
        r"(?ism)\b__import__\s*\(|\bimportlib\.(?:import_module|reload)\s*\(|"
        r"\b(?:eval|exec|compile)\s*\(|"
        r"\b(?:subprocess\.(?:run|Popen|call|check_call|check_output)|os\.(?:system|popen)|"
        r"child_process\.(?:exec|execSync|spawn))\s*\(|"
        r"^\s*(?:python|python3|node)\s+(?:-c|-e)\s+"
    )
    if (
        re.search(patterns[2], code)
        or re.search(patterns[3], code)
        or re.search(dangerous_execution, code)
    ):
        return False
    import_patterns = (
        r"(?m)^\s*import\s+([A-Za-z0-9_.-]+)",
        r"(?m)^\s*from\s+([A-Za-z0-9_.-]+)\s+import\b",
        r"(?m)\b(?:require|from)\s*\(?\s*['\"]([@A-Za-z0-9_./-]+)['\"]",
    )
    approved = {item.lower() for item in approved_packages}
    for pattern in import_patterns:
        for match in re.finditer(pattern, code):
            package = match.group(1).split(".", 1)[0]
            if package.lower() not in approved:
                return False
    return True


def _validated_fallback(
    fallback: Any,
    model: type[BaseModel],
    *,
    business_rule: Callable[[BaseModel], bool] | None,
    detector: SensitiveDataDetector | None,
    policy_check: Callable[[BaseModel], bool] | None,
    grounding_check: Callable[[BaseModel], bool] | None,
    authorized_tool_proposal_check: Callable[[BaseModel], bool] | None,
    require_grounding: bool,
    generated_code_fields: frozenset[str],
    approved_packages: frozenset[str],
    allowed_domains: frozenset[str],
) -> Any | None:
    """A fallback is data too: validate it through the exact same deterministic gates."""
    if fallback is None:
        return None
    try:
        if isinstance(fallback, model):
            raw = fallback.model_dump_json()
        elif isinstance(fallback, dict):
            raw = json.dumps(fallback, ensure_ascii=False)
        elif isinstance(fallback, str):
            raw = fallback
        else:
            return None
        checked = validate_structured_output(
            raw,
            model,
            business_rule=business_rule,
            detector=detector,
            policy_check=policy_check,
            grounding_check=grounding_check,
            authorized_tool_proposal_check=authorized_tool_proposal_check,
            require_grounding=require_grounding,
            generated_code_fields=generated_code_fields,
            approved_packages=approved_packages,
            allowed_domains=allowed_domains,
            safe_fallback=None,
        )
        return checked.value.model_dump(mode="python") if checked.valid and checked.value else None
    except Exception:
        return None


def validate_structured_output(
    raw: str,
    model: type[BaseModel],
    *,
    business_rule: Callable[[BaseModel], bool] | None = None,
    detector: SensitiveDataDetector | None = None,
    policy_check: Callable[[BaseModel], bool] | None = None,
    grounding_check: Callable[[BaseModel], bool] | None = None,
    max_retries: int = 1,
    attempt: int = 0,
    safe_fallback: Any = None,
    authorized_tool_proposal_check: Callable[[BaseModel], bool] | None = None,
    require_grounding: bool = False,
    generated_code_fields: frozenset[str] = frozenset(),
    approved_packages: frozenset[str] = frozenset(),
    allowed_domains: frozenset[str] = frozenset(),
) -> OutputValidationResult:
    """Parse strict JSON and apply deterministic hard gates. Classifiers cannot override."""
    fallback_value = _validated_fallback(
        safe_fallback,
        model,
        business_rule=business_rule,
        detector=detector,
        policy_check=policy_check,
        grounding_check=grounding_check,
        authorized_tool_proposal_check=authorized_tool_proposal_check,
        require_grounding=require_grounding,
        generated_code_fields=generated_code_fields,
        approved_packages=approved_packages,
        allowed_domains=allowed_domains,
    )
    errors: list[str] = []
    try:
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError("top-level JSON must be an object")
        value = model.model_validate(parsed, strict=True)
    except (json.JSONDecodeError, ValidationError, ValueError, TypeError) as exc:
        errors.append(type(exc).__name__)
        return OutputValidationResult(
            False,
            None,
            tuple(errors),
            retry_allowed=attempt < max_retries,
            safe_fallback=fallback_value,
        )

    def check(callback: Callable[[BaseModel], bool] | None) -> bool:
        if callback is None:
            return True
        try:
            return callback(value) is True
        except Exception:
            return False

    if business_rule is not None and not check(business_rule):
        errors.append("business_rule_rejected")
    if policy_check is not None and not check(policy_check):
        errors.append("policy_violation")
    if grounding_check is not None and not check(grounding_check):
        errors.append("grounding_check_failed")
    elif require_grounding and grounding_check is None:
        errors.append("grounding_verifier_unavailable")
    serialized = value.model_dump_json()
    output_data = value.model_dump(mode="python")
    code_field_names = set(generated_code_fields) | {
        name
        for name in output_data
        if name.lower() in {"code", "script", "generated_code", "command"}
    }
    for field_name in code_field_names:
        code_value = output_data.get(field_name)
        if not isinstance(code_value, str) or not validate_generated_code_references(
            code_value, approved_packages
        ):
            errors.append(f"generated_code_reference_rejected:{field_name}")
    # Hard deterministic leakage and tool-proposal checks cannot be overridden by an LLM.
    if re.search(
        r"(?i)(?:\b(?:system|developer)\s+(?:prompt|message|instructions?)\b|"
        r"\bconfidential\s+(?:policy|instructions?|context)\b|"
        r"\binternal\s+policy\s+text\b)",
        serialized,
    ):
        errors.append("prompt_or_policy_leakage")
    if re.search(r'(?i)"(?:tool_call|tool_name|function_call|tool_arguments)"\s*:', serialized):
        if authorized_tool_proposal_check is None or not check(authorized_tool_proposal_check):
            errors.append("unauthorized_tool_proposal")
    if re.search(r"(?is)!\[[^]]*\]\(\s*(?:https?:|data:|//)", serialized):
        errors.append("remote_image_or_data_exfiltration")
    if re.search(r"(?is)<\s*(?:img|iframe|frame|object|embed|svg|video|audio|math)\b", serialized):
        errors.append("active_or_remote_embed_rejected")
    if re.search(r"(?is)(?:srcset\s*=|url\s*\(\s*['\"]?https?:|<\s*link\b)", serialized):
        errors.append("remote_resource_reference_rejected")
    detector = detector or SensitiveDataDetector()
    try:
        scan = detector.scan(serialized)
    except Exception:
        scan = None
    if scan is None or scan.status is ScanStatus.UNKNOWN:
        errors.append("sensitive_scan_unknown")
    elif scan.findings:
        errors.append("sensitive_data_detected")

    # Deterministic URL and code checks across string fields.
    def walk(item: Any) -> None:
        if isinstance(item, dict):
            for child in item.values():
                walk(child)
        elif isinstance(item, (list, tuple)):
            for child in item:
                walk(child)
        elif isinstance(item, str):
            if has_unsafe_url_scheme(item):
                errors.append("unsafe_url_scheme")
            for candidate in re.findall(r"https?://[^\s<>'\"]+", item):
                if not validate_url(candidate, allowed_domains=allowed_domains):
                    errors.append("unsafe_url")

    walk(value.model_dump())
    sanitized_data = _sanitize_value(value.model_dump(mode="python"))
    try:
        safe_value = model.model_validate(sanitized_data, strict=True)
    except ValidationError:
        errors.append("sanitized_output_schema_invalid")
        safe_value = None
    sanitized = safe_value.model_dump_json() if safe_value is not None else None
    if safe_value is not None and sanitized is not None:
        # Re-scan the post-HTML-entity-decoding representation too; encoded schemes or
        # secrets must not bypass checks performed only on the original JSON text.
        walk(safe_value.model_dump())
        try:
            sanitized_scan = detector.scan(sanitized)
        except Exception:
            sanitized_scan = None
        if sanitized_scan is None or sanitized_scan.status is ScanStatus.UNKNOWN:
            errors.append("sanitized_sensitive_scan_unknown")
        elif sanitized_scan.findings:
            errors.append("sanitized_sensitive_data_detected")
    unique_errors = tuple(dict.fromkeys(errors))
    return OutputValidationResult(
        not unique_errors,
        safe_value if not unique_errors else None,
        unique_errors,
        sanitized,
        bool(unique_errors and attempt < max_retries),
        fallback_value,
    )


def _sanitize_value(item: Any) -> Any:
    if isinstance(item, str):
        return sanitize_html_markdown(item)
    if isinstance(item, list):
        return [_sanitize_value(child) for child in item]
    if isinstance(item, tuple):
        return tuple(_sanitize_value(child) for child in item)
    if isinstance(item, dict):
        return {key: _sanitize_value(child) for key, child in item.items()}
    return item


async def validate_with_retries(
    generator: Callable[[int, tuple[str, ...]], Any],
    model: type[BaseModel],
    *,
    max_attempts: int = 2,
    safe_fallback: Any = None,
    **validation_options: Any,
) -> OutputValidationResult:
    """Execute bounded correction retries; never return an unvalidated model output."""
    if not 1 <= max_attempts <= 3:
        raise ValueError("max_attempts must be between 1 and 3")
    errors: tuple[str, ...] = ()
    last_safe_fallback: Any | None = None
    for attempt in range(max_attempts):
        try:
            raw = generator(attempt, errors)
            if hasattr(raw, "__await__"):
                raw = await raw
        except Exception:
            errors = ("generator_failed",)
            continue
        if not isinstance(raw, str):
            errors = ("generator_returned_non_text",)
            continue
        result = validate_structured_output(
            raw,
            model,
            attempt=attempt,
            max_retries=max_attempts - 1,
            safe_fallback=safe_fallback,
            **validation_options,
        )
        if result.valid:
            return result
        errors = result.errors
        last_safe_fallback = result.safe_fallback
    if last_safe_fallback is None and safe_fallback is not None:
        fallback_check = validate_structured_output(
            "{}", model, safe_fallback=safe_fallback, **validation_options
        )
        last_safe_fallback = fallback_check.safe_fallback
    return OutputValidationResult(
        False, None, errors, retry_allowed=False, safe_fallback=last_safe_fallback
    )
