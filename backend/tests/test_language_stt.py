"""Multilingual analysis and original-transcript preservation."""

from app.language.analysis import analyse
from app.language.contracts import AmbiguityKind, InputMode
from app.language.responses import TEMPLATES
from tests.iare_fakes import say


def kinds(text, **kw):
    return {a.kind for a in analyse(say(text, **kw)).ambiguities}


def voice(text, confidence=0.95, **kw):
    return kinds(text, mode=InputMode.VOICE, confidence=confidence, **kw)


def test_original_is_never_overwritten():
    trace = analyse(say("  बिजली का बिल  ५०० रुपये भरो "))
    assert trace.original.transcript == "  बिजली का बिल  ५०० रुपये भरो "
    assert trace.normalized.text == "बिजली का बिल 500 रुपये भरो"
    assert trace.normalized.original_sha256 == trace.original.sha256
    assert trace.to_record()["original"]["transcript"] == trace.original.transcript
    assert [e.value for e in trace.entities] == ["500"]


def test_languages():
    assert analyse(say("Cancel my flight")).normalized.language == "en"
    assert analyse(say("Meri flight cancel karo")).normalized.language == "hi-Latn"
    assert analyse(say("मेरी फ्लाइट रद्द करो")).normalized.language == "hi"
    assert len({frozenset(v) for v in TEMPLATES.values()}) == 1


def test_critical_ambiguities():
    assert AmbiguityKind.NEGATION in kinds("flight cancel mat karo")
    assert AmbiguityKind.NEGATION in kinds("बिल मत भरो")
    assert AmbiguityKind.CANCELLATION_INTENT in kinds("kya main flight cancel kar sakta hoon?")
    assert AmbiguityKind.DATE in kinds("kal ki flight book karo")
    assert AmbiguityKind.DATE in kinds("book for 03/04")
    assert AmbiguityKind.TIME in kinds("5 baje ki train book karo")
    assert AmbiguityKind.AMOUNT in kinds("pay Rs 500 or Rs 5000")
    assert AmbiguityKind.BOOKING_REFERENCE in kinds("cancel booking A B 1 2 3")
    assert AmbiguityKind.MISSING_WORDS in kinds("cancel my ... booking")
    names = analyse(say("Rahul ko bhejo"), candidates={"name": ["Rahul Sharma", "Rahul Verma"]})
    assert AmbiguityKind.NAME in {a.kind for a in names.ambiguities}


def test_voice_uncertainty():
    assert AmbiguityKind.VOICE_RECOGNITION in voice("cancel my booking", confidence=0.4)
    assert AmbiguityKind.VOICE_RECOGNITION in voice("pay 1500", alternatives=["pay 15000"])
    assert AmbiguityKind.SIMILAR_SOUNDING in voice("pay fifteen rupees")
    assert not voice("Meri flight cancel karo")
