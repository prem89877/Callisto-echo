"""Prompt 5/7 reliability components (conflicts, retry, failures, recovery, outcomes).

Ownership (I4/I5): AISL validates, AASF authorizes, IARE reasons, WORE owns state
transitions, UMCS stores. Nothing here authorizes, dispatches or persists.
NOT INTEGRATED into any runtime caller yet (see docs/PROMPT5_*.md).
Prompt 6 adds ``token_policy`` (processing-profile and context-manifest helpers only).
"""
