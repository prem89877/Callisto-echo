"""Supabase Auth integration (Phase 2.3).

Supabase Auth is the identity provider. This package only *verifies* Supabase-issued
access tokens and talks to the Supabase Auth REST API; it never stores passwords.

``exceptions``, ``models`` and ``verifier`` have no FastAPI dependency so the
verification logic can be tested in isolation.
"""
