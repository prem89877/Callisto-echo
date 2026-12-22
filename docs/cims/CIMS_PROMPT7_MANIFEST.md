# CIMS Prompt 7 manifest

New (full files):
- backend/app/cims/contracts/{__init__,specs,adapters}.py: versioned contracts, guards
- backend/app/cims/security/{__init__,egress}.py: SSRF checks
- backend/app/cims/ops/{__init__,admin}.py: admin read contract
- backend/tests/test_cims_contracts_security.py
- backend/tests/test_cims_contracts_failure_injection.py
- docs/cims/{MODULE_CONTRACTS,SECURITY_REPORT_PROMPT7,CIMS_PROMPT7_MANIFEST}.md

Changed (diff only): patches/cims_prompt7_existing_files.patch
- cims/metadata/models.py, cims/auth/oauth.py: SSRF check
- cims/redaction.py: token query parameters

Apply from the repository root: `patch -p1 < patches/cims_prompt7_existing_files.patch`.
No migration, dependency or environment variable added. No provider setup required.
