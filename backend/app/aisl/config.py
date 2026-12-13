"""Small, typed AISL configuration foundation; no runtime secrets belong here."""

from dataclasses import dataclass

MAX_HEURISTIC_SCAN_CHARS = 1_000_000


@dataclass(frozen=True, slots=True)
class AISLConfig:
    enabled: bool = True
    max_content_chars: int = 1_000_000
    require_verified_provenance_for_sensitive_actions: bool = True
    unknown_outcome: str = "UNKNOWN"
    policy_version: str = "aisl-foundation-v1"

    def __post_init__(self) -> None:
        # Upper bound equals the deterministic heuristic scan window (1 MB). A larger limit
        # would let an attacker pad content so that trailing text escapes inspection.
        if not 1 <= self.max_content_chars <= MAX_HEURISTIC_SCAN_CHARS:
            raise ValueError(
                f"AISL max_content_chars must be between 1 and {MAX_HEURISTIC_SCAN_CHARS}"
            )
        if self.unknown_outcome != "UNKNOWN":
            raise ValueError("AISL unknown outcome must remain fail-closed UNKNOWN")
        if not self.policy_version or len(self.policy_version) > 64:
            raise ValueError("AISL policy_version must contain 1-64 characters")
