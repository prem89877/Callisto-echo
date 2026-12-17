"""Cross-component contract layer (Problem 2, Prompt 7).

A leaf package: components may import it; it defines no runtime behaviour and grants nothing.
"""

from app.contracts.enums import SCHEMA_VERSION

__all__ = ["SCHEMA_VERSION"]
