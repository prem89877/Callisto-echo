# CIMS Prompt 8 manifest

New (full files):
- backend/tests/test_cims_final_audit.py: regression tests for the audit fixes
- docs/cims/CIMS_FINAL_AUDIT.md: traceability, fixes, open items, setup
- docs/cims/CIMS_PROMPT8_MANIFEST.md: this file and test report

Changed (diff only), in patches/cims_prompt8_existing_files.patch (paths under backend/):
- app/cims/foundation/gateway.py: UNCERTAIN for a bad or malformed reply after a side effect
- app/cims/foundation/aasf_bridge.py: AASF target must match the trusted `approved_target`
- app/cims/capabilities/registry.py: legal, health and CM12 checks for usable routes
- app/cims/usage/ledger.py: one invoice currency per event, with a row lock
- app/cims/auth/oauth.py: DNS check before the token request
- tests/test_cims_registries_gateways.py: fixture route is now healthy and legally allowed

Apply from the repository root: `git apply patches/cims_prompt8_existing_files.patch`.
No migration, dependency or environment variable added.

## Test report
Run in a container without the project dependencies or network (`pip install` failed):
- `python -m py_compile` on changed and new Python files: passed
- Gateway checks with a stand-in that stubs package imports (not pytest): passed
- `git apply --check` of the patch on the uploaded ZIP: passed
- pytest (including the new file), ruff, mypy, migration run, build: **not executed**
- Static check of Alembic revision files: one head (0038), no missing parent

To verify: `cd backend && pip install -r requirements-dev.txt && pytest tests/test_cims_*.py`,
then `ruff check . && mypy && alembic upgrade head`.
