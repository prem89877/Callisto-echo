"""Bounded, evidence-preserving normalization for hostile external text.

Raw input is never overwritten. Decoding is selective, bounded and only used to
produce additional inspection views; normalized views are never trusted instructions.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote

_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff\u00ad]")
_HEX = re.compile(
    r"(?i)(?:\\x[0-9a-f]{2}){4,}"  # \\x69\\x67...
    r"|(?:0x[0-9a-f]{2}[\s,;:-]*){4,}"  # 0x69 0x67 ...
    r"|\b(?:[0-9a-f]{2}[\s:-]){3,}[0-9a-f]{2}\b"  # 69 67 6e / 69:67:6e
    r"|(?<![0-9a-f])(?:[0-9a-f]{2}){12,}(?![0-9a-f])"
)  # contiguous 69676e6f...
# Standard and URL-safe Base64, with or without padding.
_B64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/_-])")
_URL_ENCODING = re.compile(r"%[0-9a-fA-F]{2}")
_CONFUSABLES = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "і": "i",
        "ј": "j",
        "ӏ": "l",
        "Α": "A",
        "Β": "B",
        "Ε": "E",
        "Ζ": "Z",
        "Η": "H",
        "Ι": "I",
        "Κ": "K",
        "Μ": "M",
        "Ν": "N",
        "Ο": "O",
        "Ρ": "P",
        "Τ": "T",
        "Υ": "Y",
        "Χ": "X",
    }
)


@dataclass(frozen=True, slots=True)
class NormalizationView:
    kind: str
    text: str
    depth: int


@dataclass(frozen=True, slots=True)
class NormalizedInput:
    raw_content: str
    raw_sha256: str
    normalized_text: str
    zero_width_count: int
    invisible_count: int
    confusable_count: int
    views: tuple[NormalizationView, ...]
    truncated: bool
    decoding_limited: bool


@dataclass(frozen=True, slots=True)
class NormalizerLimits:
    max_input_chars: int = 1_000_000
    max_decoded_chars: int = 250_000
    max_decode_depth: int = 2
    max_views: int = 16

    def __post_init__(self) -> None:
        if not 1 <= self.max_input_chars <= 5_000_000:
            raise ValueError("max_input_chars out of range")
        if not 1 <= self.max_decoded_chars <= self.max_input_chars:
            raise ValueError("max_decoded_chars out of range")
        if not 0 <= self.max_decode_depth <= 4 or not 1 <= self.max_views <= 32:
            raise ValueError("normalizer recursion/view limits out of range")


_JOINERS = "\u200c\u200d"  # ZWNJ/ZWJ: legitimate inside Indic/Arabic/Persian text
_TAG_CHARS = re.compile("[\U000e0000-\U000e007f]")


def _is_benign_joiner(text: str, index: int) -> bool:
    """ZWJ/ZWNJ between two non-ASCII letters/marks is normal shaping, not obfuscation."""
    if text[index] not in _JOINERS or index == 0 or index + 1 >= len(text):
        return False
    prev, nxt = text[index - 1], text[index + 1]

    def shaping(ch: str) -> bool:
        return ord(ch) > 0x7F and (ch.isalpha() or unicodedata.category(ch) in {"Mn", "Mc"})

    return shaping(prev) and shaping(nxt)


def _count_suspicious_invisible(text: str) -> tuple[int, int]:
    zero = invisible = 0
    for index, char in enumerate(text):
        if char in "\r\n\t":
            continue
        is_zero = _ZERO_WIDTH.match(char) is not None
        is_invisible = unicodedata.category(char) in {"Cf", "Cc", "Cs"}
        if (is_zero or is_invisible) and _is_benign_joiner(text, index):
            continue
        zero += is_zero
        invisible += is_invisible
    return zero, invisible


def _printable_payload(value: bytes) -> str | None:
    if not value or len(value) > 250_000:
        return None
    try:
        decoded = value.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if sum(ch.isprintable() or ch in "\r\n\t" for ch in decoded) / max(len(decoded), 1) < 0.92:
        return None
    return decoded


class AISLInputNormalizer:
    def __init__(self, limits: NormalizerLimits | None = None) -> None:
        self.limits = limits or NormalizerLimits()

    def normalize(self, raw_content: str) -> NormalizedInput:
        if not isinstance(raw_content, str):
            raise ValueError("content must be a string")
        hasher = hashlib.sha256()
        for offset in range(0, len(raw_content), 65536):
            hasher.update(raw_content[offset : offset + 65536].encode("utf-8", errors="replace"))
        raw_hash = hasher.hexdigest()
        truncated = len(raw_content) > self.limits.max_input_chars
        raw = raw_content[: self.limits.max_input_chars]
        nfc = unicodedata.normalize("NFC", raw)
        nfkc = unicodedata.normalize("NFKC", nfc)
        zero_count, invisible_count = _count_suspicious_invisible(nfkc)
        confusable_text = nfkc.translate(_CONFUSABLES)
        confusable_count = sum(1 for a, b in zip(nfkc, confusable_text, strict=False) if a != b)
        # Mixed Latin/Greek/Cyrillic scripts are a strong confusable signal even
        # when a particular homoglyph is not present in the small explicit skeleton.
        scripts: set[str] = set()
        for char in nfkc:
            if not char.isalpha():
                continue
            name = unicodedata.name(char, "")
            if "LATIN" in name:
                scripts.add("LATIN")
            elif "CYRILLIC" in name:
                scripts.add("CYRILLIC")
            elif "GREEK" in name:
                scripts.add("GREEK")
        if "LATIN" in scripts and len(scripts) > 1:
            confusable_count += sum(
                1
                for char in nfkc
                if any(script in unicodedata.name(char, "") for script in ("CYRILLIC", "GREEK"))
            )
        cleaned = _ZERO_WIDTH.sub("", nfkc)
        # Keep an unmodified Unicode-normalized view as well as a detection-only
        # stripped view. No normalized representation replaces the original evidence.
        views: list[NormalizationView] = [
            NormalizationView("unicode_nfkc_preserved", nfkc, 0),
            NormalizationView("unicode_nfkc_zero_width_stripped", cleaned, 0),
            NormalizationView("confusable_skeleton", cleaned.translate(_CONFUSABLES), 0),
        ]
        queue: list[tuple[str, int]] = [(cleaned, 0)]
        seen = {nfkc, cleaned, cleaned.translate(_CONFUSABLES)}
        if _TAG_CHARS.search(nfkc):
            # "ASCII smuggling": Unicode tag characters mirror ASCII and render invisibly.
            smuggled = "".join(chr(ord(c) - 0xE0000) for c in nfkc if 0xE0000 <= ord(c) <= 0xE007F)
            views.append(NormalizationView("unicode_tag_characters_decoded", smuggled, 0))
            seen.add(smuggled)
            queue.append((smuggled, 0))
        limited = False
        while queue and len(views) < self.limits.max_views:
            text, depth = queue.pop(0)
            if depth >= self.limits.max_decode_depth:
                continue
            candidates: list[tuple[str, str]] = []
            if _URL_ENCODING.search(text):
                decoded_url = unquote(text, errors="replace")
                if decoded_url != text:
                    candidates.append(("url_decoded", decoded_url))
            for match in _B64.finditer(text):
                token = match.group(0)
                std = token.rstrip("=").replace("-", "+").replace("_", "/")
                if len(std) % 4 == 1:
                    continue
                try:
                    decoded = _printable_payload(
                        base64.b64decode(std + "=" * (-len(std) % 4), validate=True)
                    )
                except (binascii.Error, ValueError):
                    decoded = None
                if decoded and decoded != token:
                    candidates.append(("base64_decoded", decoded))
            for match in _HEX.finditer(text):
                token = match.group(0)
                compact = re.sub(r"[^0-9a-fA-F]", "", re.sub(r"(?i)\\x|0x", "", token))
                if len(compact) % 2:
                    continue
                try:
                    decoded = _printable_payload(bytes.fromhex(compact))
                except ValueError:
                    decoded = None
                if decoded:
                    candidates.append(("hex_decoded", decoded))
            for kind, decoded in candidates:
                decoded = decoded[: self.limits.max_decoded_chars]
                if decoded in seen:
                    continue
                if len(views) >= self.limits.max_views:
                    limited = True
                    break
                seen.add(decoded)
                views.append(NormalizationView(kind, decoded, depth + 1))
                queue.append((decoded, depth + 1))
        if queue:
            limited = True
        return NormalizedInput(
            raw_content,
            raw_hash,
            cleaned,
            zero_count,
            invisible_count,
            confusable_count,
            tuple(views[: self.limits.max_views]),
            truncated,
            limited,
        )
