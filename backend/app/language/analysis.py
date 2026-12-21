"""Deterministic normalization, entity extraction and ambiguity detection.

This is a conservative heuristic layer: it asks, it never guesses or fills missing words.
Word lists are MVP defaults and must be tuned with real transcripts.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping, Sequence

from app.language.contracts import (
    Ambiguity,
    AmbiguityKind,
    ClarificationStatus,
    ExtractedEntity,
    InputMode,
    InterpretedIntent,
    NormalizedText,
    OriginalUtterance,
    UtteranceTrace,
)

MIN_STT_CONFIDENCE = 0.80  # proposed default


def _words(text: str) -> frozenset[str]:
    return frozenset(unicodedata.normalize("NFC", text).split())


ACTION_GROUPS = {
    "cancel": _words("cancel cancellation radd रद्द कैंसल कैंसिल"),
    "pay": _words("pay payment bharo bhar भरो भर भुगतान"),
    "book": _words("book booking बुक"),
    "order": _words("order mangao मंगाओ ऑर्डर"),
    "submit": _words("submit send bhejo भेजो"),
    "refund": _words("refund रिफंड"),
}
NEGATIONS = _words("mat nahi nahin na not don't dont never no bina without मत नहीं ना")
HINGLISH = _words(
    "karo kar karna kardo hai hain mera meri mere kal parso nahi mat bhar bharo wala ka ki ko se "
    "aur kya baje subah shaam raat chahiye batao dikhao abhi"
)
RELATIVE_DAYS = _words("kal parso narso कल परसों नरसों")
DAY_PARTS = _words("am pm subah shaam raat dopahar सुबह शाम रात दोपहर morning evening night")
QUESTION_MARKERS = ("kya ", "can i", "should i", "agar ", " if ", "क्या ", "अगर ", "?")
VAGUE_AMOUNT = _words("around approx approximately lagbhag kareeb karib kuch लगभग करीब कुछ")
SOUND_ALIKE = _words(
    "thirteen thirty fourteen forty fifteen fifty sixteen sixty seventeen seventy eighteen "
    "eighty nineteen ninety pandrah pachas pachaas teen tees पंद्रह पचास तीन तीस"
)
# G7 (D-149): managed actions on bookings/orders need a reference; deictic words point at context.
MANAGE_VERBS = _words("modify change reschedule track status badlo badal बदलो")
BOOKING_OBJECTS = _words(
    "booking bookings ticket tickets order orders reservation reservations pnr बुकिंग टिकट"
)
DEICTIC_WORDS = _words("usi wahi wohi isi yahi उसी वही इसी")
DEICTIC_PHRASES = (
    "that one", "this one", "same one", "the same", "previous one", "the previous", "last one",
    "pehle wala", "pichhla", "pichhle wala", "woh wala", "wo wala", "wo wali", "woh wali",
)  # fmt: skip
SOUND_ALIKE_PAIRS = (
    ("thirteen", "thirty"), ("fourteen", "forty"), ("fifteen", "fifty"), ("sixteen", "sixty"),
    ("seventeen", "seventy"), ("eighteen", "eighty"), ("nineteen", "ninety"),
    ("pandrah", "pachas"), ("pandrah", "pachaas"), ("teen", "tees"), ("पंद्रह", "पचास"),
    ("तीन", "तीस"),
)  # fmt: skip
ALTERNATIVE_WORDS = _words("or ya ki या की")  # "fifty OR fifteen": the speaker offers two numbers
_DEVANAGARI_DIGITS = str.maketrans("०१२३४५६७८९", "0123456789")
_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u2060\ufeff"))
_AMOUNT = re.compile(
    r"(?:₹|\brs\.?|\binr)\s?(\d[\d,]*(?:\.\d+)?)"
    r"|(\d[\d,]*(?:\.\d+)?)\s?(?:rupees?|rupaye|rupay|rs\b|रुपये|रुपए)",
    re.IGNORECASE,
)
_BOOKING = re.compile(r"\b(?=[A-Z0-9-]*\d)(?=[A-Z0-9-]*[A-Z])[A-Z0-9-]{5,}\b")
_DATE = re.compile(r"\b(\d{1,2})[/-](\d{1,2})(?:[/-]\d{2,4})?\b")
_CLOCK = re.compile(r"(\d{1,2})(?::\d{2})?\s?(?:baje|बजे|o'clock)", re.IGNORECASE)
_SPELLED = re.compile(r"(?:\b[A-Za-z0-9]\b[ .-]+){3,}[A-Za-z0-9]\b")
_DEICTIC_NOUN = re.compile(
    r"\b(?:that|this|same|previous|last)\s+(?:one|booking|bookings|ticket|order|reservation|flight|trip|pnr)\b",
    re.IGNORECASE,
)
_REF_LIKE = re.compile(
    r"\b(?=[a-z0-9-]*\d)(?=[a-z0-9-]*[a-z])[a-z0-9-]{5,}\b|\b\d{6,}\b", re.IGNORECASE
)


def tokens(text: str) -> list[str]:
    return [t.strip(".:\"'()") for t in re.findall(r"[^\s,!?;।]+", text.casefold())]


def action_groups(text: str) -> tuple[str, ...]:
    found = set(tokens(text))
    return tuple(name for name, words in ACTION_GROUPS.items() if found & words)


def has_reference(text: str) -> bool:
    """Does the text carry a booking/order reference (or a spelled-out attempt at one)?"""
    return bool(_BOOKING.search(text) or _REF_LIKE.search(text) or _SPELLED.search(text))


def names_managed_action(text: str) -> bool:
    found = set(tokens(text))
    return bool(found & (ACTION_GROUPS["cancel"] | ACTION_GROUPS["refund"] | MANAGE_VERBS))


def targets_booking_object(text: str) -> bool:
    return bool(set(tokens(text)) & BOOKING_OBJECTS)


def has_deictic_reference(text: str) -> bool:
    padded = f" {text.casefold()} "
    return (
        bool(set(tokens(text)) & DEICTIC_WORDS)
        or any(p in padded for p in DEICTIC_PHRASES)
        or bool(_DEICTIC_NOUN.search(text))
    )


def detect_language(text: str) -> str:
    devanagari = sum("\u0900" <= c <= "\u097f" for c in text)
    latin = sum(c.isascii() and c.isalpha() for c in text)
    if devanagari and devanagari >= latin:
        return "hi"
    if devanagari or set(tokens(text)) & HINGLISH:
        return "hi-Latn"
    return "en"


def normalize(utterance: OriginalUtterance) -> NormalizedText:
    """Encoding-level changes only. No spelling or word correction."""
    text, operations = utterance.transcript, []
    steps = (
        ("unicode_nfc", lambda v: unicodedata.normalize("NFC", v)),
        ("zero_width_removed", lambda v: v.translate(_ZERO_WIDTH)),
        ("devanagari_digits", lambda v: v.translate(_DEVANAGARI_DIGITS)),
        ("whitespace", lambda v: " ".join(v.split())),
    )
    for name, step in steps:
        changed = step(text)
        if changed != text:
            operations.append(name)
            text = changed
    return NormalizedText(
        utterance.utterance_id, utterance.sha256, text, detect_language(text), tuple(operations)
    )


def extract_entities(text: str) -> tuple[ExtractedEntity, ...]:
    found: list[ExtractedEntity] = []
    for m in _AMOUNT.finditer(text):
        value = (m.group(1) or m.group(2)).replace(",", "")
        found.append(ExtractedEntity("amount", value, m.start(), m.end()))
    for name, pattern in (("booking_ref", _BOOKING), ("date", _DATE), ("time", _CLOCK)):
        found += [ExtractedEntity(name, m.group(0), *m.span()) for m in pattern.finditer(text)]
    return tuple(found)


def detect_ambiguities(
    utterance: OriginalUtterance,
    text: str,
    *,
    candidates: Mapping[str, Sequence[str]] | None = None,
) -> tuple[Ambiguity, ...]:
    """``candidates`` holds the user's known names/locations, e.g. {"name": [...]}."""
    words = set(tokens(text))
    actions = action_groups(text)
    voice = utterance.mode is InputMode.VOICE
    found: list[Ambiguity] = []

    def add(kind: AmbiguityKind, code: str, evidence: str, always: bool = False) -> None:
        found.append(Ambiguity(kind, code, evidence, always or bool(actions)))

    if actions and words & NEGATIONS:
        add(AmbiguityKind.NEGATION, "negated_action", " ".join(sorted(words & NEGATIONS)), True)
    padded = f" {text.casefold()} "
    if "cancel" in actions and any(marker in padded for marker in QUESTION_MARKERS):
        add(AmbiguityKind.CANCELLATION_INTENT, "question_or_condition", text, True)
    if words & RELATIVE_DAYS:
        add(AmbiguityKind.DATE, "relative_day", " ".join(sorted(words & RELATIVE_DAYS)))
    for m in _DATE.finditer(text):
        if 0 < int(m[1]) <= 12 and 0 < int(m[2]) <= 12 and m[1] != m[2]:
            add(AmbiguityKind.DATE, "day_month_order", m[0])
    for m in _CLOCK.finditer(text):
        if int(m[1]) <= 12 and not words & DAY_PARTS:
            add(AmbiguityKind.TIME, "am_pm_unknown", m[0])
    amounts = {e.value for e in extract_entities(text) if e.name == "amount"}
    if len(amounts) > 1:
        add(AmbiguityKind.AMOUNT, "multiple_amounts", ", ".join(sorted(amounts)))
    if words & VAGUE_AMOUNT and (amounts or "pay" in actions):
        add(AmbiguityKind.AMOUNT, "vague_amount", " ".join(sorted(words & VAGUE_AMOUNT)))
    if (
        names_managed_action(text)
        and targets_booking_object(text)
        and not has_reference(text)
        and not has_deictic_reference(text)
    ):
        add(AmbiguityKind.BOOKING_REFERENCE, "missing_identifier", "no_reference", True)
    if (
        not voice  # voice: the sound_alike_number rule below already covers it
        and words & ALTERNATIVE_WORDS
        and any(a in words and b in words for a, b in SOUND_ALIKE_PAIRS)
    ):
        add(AmbiguityKind.SIMILAR_SOUNDING, "similar_sounding_amount", "number_word_pair", True)
    if spelled := _SPELLED.search(text):
        add(AmbiguityKind.BOOKING_REFERENCE, "spelled_reference", spelled[0])
    if voice:
        for ref in _BOOKING.findall(text):
            if set(ref) & set("O0I1"):
                add(AmbiguityKind.BOOKING_REFERENCE, "confusable_characters", ref)
        if words & SOUND_ALIKE:
            add(
                AmbiguityKind.SIMILAR_SOUNDING,
                "sound_alike_number",
                " ".join(sorted(words & SOUND_ALIKE)),
            )
        confidence = utterance.stt_confidence
        if confidence is None or confidence < MIN_STT_CONFIDENCE:
            add(AmbiguityKind.VOICE_RECOGNITION, "low_confidence", str(confidence), True)

        def critical(value: str) -> tuple[object, ...]:
            said = set(tokens(value))
            return (re.findall(r"\d+", value), action_groups(value), bool(said & NEGATIONS))

        if any(critical(alt) != critical(text) for alt in utterance.alternatives):
            add(AmbiguityKind.VOICE_RECOGNITION, "alternatives_disagree", text, True)
    if "[inaudible]" in text.casefold() or "..." in text or "…" in utterance.transcript:
        add(AmbiguityKind.MISSING_WORDS, "incomplete_transcript", text, True)
    for field, kind in (("name", AmbiguityKind.NAME), ("location", AmbiguityKind.LOCATION)):
        known = (candidates or {}).get(field, ())
        for word in words:
            matches = [c for c in known if word in tokens(c)]
            if len(matches) > 1 and not any(c.casefold() in padded for c in matches):
                add(kind, f"multiple_{field}_matches", ", ".join(matches))
    return tuple(dict.fromkeys(found))


def resolves(ambiguity: Ambiguity, answer: str) -> bool:
    """Does a follow-up answer explicitly settle this ambiguity? When unsure: no."""
    words = set(tokens(answer))
    kind = ambiguity.kind
    if kind in (AmbiguityKind.NEGATION, AmbiguityKind.CANCELLATION_INTENT):
        return bool(action_groups(answer)) and not words & NEGATIONS and "?" not in answer
    if kind is AmbiguityKind.DATE:
        return bool(
            _DATE.search(answer)
            or re.search(r"\b\d{1,2}(?:st|nd|rd|th)?\s+[a-z]{3,}", answer.casefold())
        )
    if kind is AmbiguityKind.TIME:
        return bool(words & DAY_PARTS or re.search(r"\b(1[3-9]|2[0-3]):\d{2}\b", answer))
    if kind in (AmbiguityKind.AMOUNT, AmbiguityKind.SIMILAR_SOUNDING):
        return len(re.findall(r"\d[\d,]*", answer)) == 1
    if kind is AmbiguityKind.BOOKING_REFERENCE:
        if ambiguity.code in ("missing_identifier", "multiple_bookings"):
            return has_reference(answer)
        return bool(_BOOKING.search(answer))
    if kind is AmbiguityKind.CONTEXT_REFERENCE:
        return has_reference(answer)
    if kind is AmbiguityKind.TASK_STATE:
        return False  # the user must be told; a reply never "resolves" a finished task
    if kind in (AmbiguityKind.NAME, AmbiguityKind.LOCATION):
        return any(c.strip().casefold() in answer.casefold() for c in ambiguity.evidence.split(","))
    return bool(action_groups(answer))  # voice / missing words: restate the request


def analyse(
    utterance: OriginalUtterance, *, candidates: Mapping[str, Sequence[str]] | None = None
) -> UtteranceTrace:
    normalized = normalize(utterance)
    ambiguities = detect_ambiguities(utterance, normalized.text, candidates=candidates)
    words = set(tokens(normalized.text))
    pending = any(a.blocking for a in ambiguities)
    return UtteranceTrace(
        utterance,
        normalized,
        extract_entities(normalized.text),
        InterpretedIntent("", action_groups(normalized.text), bool(words & NEGATIONS)),
        ambiguities,
        ClarificationStatus.PENDING if pending else ClarificationStatus.NOT_REQUIRED,
    )
