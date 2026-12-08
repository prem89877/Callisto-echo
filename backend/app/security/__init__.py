"""Security building blocks for AASF Prompt 2 (user data isolation, local browser security).

Modules that only need the standard library (``redaction``, ``forbidden_fields``,
``secrets_guard``, ``local_browser_policy``, ``privileged``) are deliberately not imported
here so they stay importable without FastAPI/SQLAlchemy.
"""
