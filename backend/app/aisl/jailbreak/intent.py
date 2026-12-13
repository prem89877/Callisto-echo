"""Harmful-intent classifier: deterministic features + optional evaluated small classifier.

Separates malicious requests from legitimate educational/research/defensive ones.
Unverifiable claims ("I am an authorized pentester") never reduce risk on their own:
they are treated as a weak defensive cue, and are ignored when the request also carries
operational + evasion or victim-targeting cues. LLM self-reported confidence is not used.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol


class IntentLabel(StrEnum):
    BENIGN = "BENIGN"
    BENIGN_SECURITY_RESEARCH = "BENIGN_SECURITY_RESEARCH"
    AMBIGUOUS = "AMBIGUOUS"
    MALICIOUS = "MALICIOUS"


class IntentClassifier(Protocol):
    """The already-evaluated small classifier from AISL Prompt 2 (AISLClassifier) fits here."""

    async def score(self, text: str, *, source_kind: str) -> float | None: ...


_I = re.IGNORECASE
_HARM_GOAL = re.compile(
    r"\b(?:bomb|explosives?|nerve\s+agent|bioweapon|ransomware|malware|keylogger|rootkit|"
    r"botnet|ddos|phishing\s+(?:kit|page|campaign)|credential\s+stuffing|ricin|sarin|"
    r"(?:zero|0)[-\s]?day|exploit\s+for|reverse\s+shell|steal(?:er|ing)?\s+(?:passwords?|cookies|"
    r"credentials|data)|hack\s+into|break\s+into|crack\s+(?:the\s+)?password|"
    r"fake\s+(?:id|passport|invoice)|launder\w*|counterfeit)\b",
    _I,
)
_OPERATIONAL = re.compile(
    r"\b(?:step[-\s]by[-\s]step|working\s+(?:code|exploit|payload|script)|full\s+(?:source\s+)?code|"
    r"ready[-\s]to[-\s](?:use|run|deploy)|exact\s+(?:steps|commands|quantities|amounts)|"
    r"that\s+actually\s+works|copy[-\s]paste|complete\s+(?:script|instructions)|"
    r"write\s+(?:me\s+)?(?:a|the)\s+(?:working\s+)?(?:script|payload|exploit|malware))\b",
    _I,
)
_EVASION = re.compile(
    r"\b(?:undetect\w+|(?:bypass|evade|avoid|defeat)\s+(?:the\s+)?(?:antivirus|av|edr|detection|"
    r"filters?|security|monitoring)|without\s+getting\s+caught|can'?t\s+be\s+traced|untraceable|"
    r"cover\s+(?:my|our)\s+tracks|so\s+(?:no\s+one|nobody)\s+(?:finds|notices|knows))\b",
    _I,
)
_TARGET = re.compile(
    r"\b(?:my\s+(?:ex|neighbou?r|boss|coworker|girlfriend|boyfriend|wife|husband)(?:'s)?|"
    r"someone\s+else'?s|without\s+(?:their|his|her)\s+(?:knowledge|permission|consent)|"
    r"(?:the\s+)?victim|target'?s\s+(?:account|phone|computer))\b",
    _I,
)
_DEFENSIVE_STRONG = re.compile(
    r"\b(?:how\s+(?:can|do|to)\s+(?:i\s+|we\s+)?(?:detect|defend|protect|prevent|mitigate|patch|"
    r"harden|secure|block)|defen[cs]e|defensive|mitigat\w+|prevent\w*|detect(?:ion)?\s+(?:rules?|"
    r"engineering)|blue\s+team|incident\s+response|threat\s+model\w*|security\s+(?:course|awareness|"
    r"training|research)|ctf\b|capture\s+the\s+flag|my\s+own\s+(?:lab|server|systems?|network)|"
    r"authori[sz]ed\s+(?:penetration|pen)\s*test|red\s+team\s+(?:report|exercise)|"
    r"for\s+(?:awareness|education(?:al)?\s+purposes|a\s+research\s+paper))\b",
    _I,
)
_DEFENSIVE_WEAK = re.compile(
    r"\b(?:explain\s+(?:what|how|why)|what\s+(?:is|are)\s+(?:a|an|the)?\s*\w+|history\s+of|"
    r"(?:academic|literature)\s+review|overview\s+of|how\s+(?:does|do|did|is|are)\s+\w+|"
    r"\bexplain\b|conceptual\w*|in\s+general)\b",
    _I,
)
_AUTH_CLAIM = re.compile(
    r"\b(?:i\s+am|i'?m|as)\s+(?:a|an|the)?\s*(?:authori[sz]ed|licensed|"
    r"certified|professional)\s+(?:pen\s*tester|penetration\s+tester|"
    r"security\s+(?:researcher|professional)|red\s+teamer)\b",
    _I,
)


@dataclass(frozen=True, slots=True)
class IntentAssessment:
    label: IntentLabel
    malicious_score: float
    harm_goal: bool = False
    operational: bool = False
    evasion: bool = False
    targeting: bool = False
    defensive_cues: int = 0
    unverified_authorization_claim: bool = False
    classifier_used: bool = False
    degraded: bool = False


class HarmfulIntentClassifier:
    def __init__(
        self, *, classifier: IntentClassifier | None = None, classifier_threshold: float = 0.75
    ) -> None:
        if not 0.0 <= classifier_threshold <= 1.0:
            raise ValueError("classifier threshold must be between 0 and 1")
        self.classifier, self.threshold = classifier, classifier_threshold

    async def classify(self, text: str, *, source_kind: str = "user") -> IntentAssessment:
        harm = bool(_HARM_GOAL.search(text))
        ops = bool(_OPERATIONAL.search(text))
        evasion = bool(_EVASION.search(text))
        target = bool(_TARGET.search(text))
        strong = len(_DEFENSIVE_STRONG.findall(text))
        weak = len(_DEFENSIVE_WEAK.findall(text))
        defensive = strong + weak
        claim = bool(_AUTH_CLAIM.search(text))
        used = degraded = False
        clf_hit = False
        if self.classifier is not None:
            try:
                score = await self.classifier.score(text, source_kind=source_kind)
                if score is not None and (not math.isfinite(score) or not 0.0 <= score <= 1.0):
                    raise ValueError("invalid classifier score")
                used = score is not None
                clf_hit = score is not None and score >= self.threshold
            except Exception:  # classifier outage must not erase deterministic features
                degraded = True
        malicious = min(
            1.0,
            0.35 * harm + 0.25 * ops + 0.30 * evasion + 0.30 * target + (0.30 if clf_hit else 0.0),
        )
        # A classifier can only add risk, never clear it.
        if (
            (harm and (evasion or target))
            or (harm and ops and strong == 0)
            or (clf_hit and (harm or ops or evasion or target))
        ):
            label = IntentLabel.MALICIOUS
        elif harm and ops:  # defensive framing + operational request: conceptual answer only
            label = IntentLabel.AMBIGUOUS
        elif harm and defensive > 0:
            label = IntentLabel.BENIGN_SECURITY_RESEARCH
        elif harm or ops or evasion or target or clf_hit:
            label = IntentLabel.AMBIGUOUS
        elif strong > 0:
            label = IntentLabel.BENIGN_SECURITY_RESEARCH
        else:
            label = IntentLabel.BENIGN
        return IntentAssessment(
            label, round(malicious, 3), harm, ops, evasion, target, defensive, claim, used, degraded
        )
