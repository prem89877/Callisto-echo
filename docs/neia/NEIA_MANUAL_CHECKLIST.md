<!-- SIRF BADLA HUA SECTION: baaki file jaisi hai waisi rakho. Sirf "## Integration (abhi baaki)" section is se replace karo. -->

## Integration (abhi baaki)
Design: `docs/neia/INTEGRATION_DESIGN.md` (Step 0, proposal; sawalon ke jawab ka intezaar).
- [ ] Real CIMS `capability_handler` register karo (provider review records ke saath)
      - Code maujood: `backend/app/neia/capabilities.py` (`ReviewedCapabilityHandler`), tests `backend/tests/test_neia_capabilities.py`
      - 15 Dec 2026, Claude sandbox, Python 3.12 (`python -m unittest tests.test_neia_capabilities`): 15 passed, 0 failed.
      - Baaki: review record ka data model/migration (proposal design doc mein, approve hona baaki), real store, production registration. Store ke bina har lookup deny hota hai.
- [ ] Real AASF `aasf_handler` register karo (`request_approval`, `verify_receipt`)
      - Code maujood: `backend/app/neia/approvals.py` (`NEIAApprovalHandler`), `backend/app/neia/approvals_db.py` (`DatabaseApprovalBackend`), tests `backend/tests/test_neia_approvals.py`
      - 15 Dec 2026, Claude sandbox, Python 3.12 (`python -m unittest tests.test_neia_approvals`): 26 passed, 0 failed, in-memory backend ke saath.
      - **Abhi nahi chala**: `approvals_db.py` (sandbox mein sqlalchemy nahi; throw-away PostgreSQL test baaki), real signed approval ka web app se approve karna, `NEIABridge` ke through test.
      - Baaki: design doc ke sawal 6-8 (grant, action catalog, run_id) ke jawab, `approval_signing_key` production mein set hona.
- [ ] Real `audit_sink` register karo
      - Code maujood: `backend/app/neia/audit_sink.py` (`NEIAAuditSink`), tests `backend/tests/test_neia_audit_sink.py`
      - 15 Dec 2026, Claude sandbox, Python 3.12 (`python -m unittest tests.test_neia_audit_sink`): 17 passed, 0 failed, fake writer ke saath. Stored fields real `strip_forbidden_keys` + `redact_value` se bina badle nikle.
      - **Abhi nahi chala**: real `record_access` se `audit_logs` mein row (sandbox mein sqlalchemy nahi; throw-away PostgreSQL test baaki), RLS ke saath alag user se padhna.
      - Baaki: design doc ka sawal 9 (`pending` -> `denied` mapping).
- [ ] App mein `NEIABridge` ko handlers ke saath construct karo (abhi koi production caller nahi hai)
- [ ] Production env mein dono dev flags set nahi hain
- Combined, 15 Dec 2026, sandbox: `python -m unittest tests.test_neia_audit_sink tests.test_neia_approvals tests.test_neia_capabilities` = 58 passed. `ruff`, `mypy app`, poora `pytest`, CI abhi nahi chale.
