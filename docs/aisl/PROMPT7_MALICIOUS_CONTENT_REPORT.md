# AISL Prompt 7 — Component 8 Implementation Report

## Implemented

- URL/domain inspection: HTTP(S)-only parsing, user-info obfuscation checks, IDNA/punycode and mixed-script lookalike indicators, DNS resolution, rejection of private/loopback/link-local/reserved/non-global answers, metadata/internal hostname blocks, reputation and domain-age provider ports, and bounded redirect-chain inspection with DNS revalidation on every hop.
- File inspection: narrow allowlist, magic-byte signatures plus basic structural checks, extension mismatch detection, executable/active OLE container denial, archive format identification, macro/script/path/symlink indicators, and strict file/archive/entry/ratio/nesting/member-read limits.
- Antivirus: selected ClamAV `clamd` INSTREAM as the basic open-source scanning integration. Adapter supports a private Unix socket or explicitly configured host/port and enforces scan timeout/size bounds. No clamd binary, Python binding, daemon or signature database was installed in the implementation environment; absent, timed-out, malformed or failed AV responses return UNKNOWN and quarantine.
- Payload inspection: deterministic indicators for XSS, SQL injection, SSRF metadata targets, command injection, path traversal, malicious redirects, suspicious scripts/embedded active content and dangerous macros.
- Quarantine: metadata-only PostgreSQL model and migration, tenant/owner binding, SHA-256, sanitized original filename, media type, scan results, evidence, reason, retention and state. Blob bytes are stored through an injected private-storage port; database stores only the opaque object key. Metadata reads do not expose blob bytes. Release requires a fresh AASF `PERMIT`, verifies content hash, and uses a conditional state transition.
- Shared outcomes: CLEAN maps only to `ALLOW_WITH_RESTRICTIONS`; SUSPICIOUS and UNKNOWN map to `QUARANTINE`; MALICIOUS maps to `BLOCK`. A clean scanner result is not a guarantee and is not an authorization decision.
- Future YARA, sandbox detonation, Firecracker, gVisor, behavioral malware analysis and SIEM/SOAR remain deferred.

## Scanner/provider decisions and limits

- ClamAV was selected as the basic AV engine because its daemon INSTREAM protocol can be integrated without shelling out to an untrusted filename or installing a Python extension. Production requires a managed, patched `clamd` service and current signatures. The current environment did not have `clamscan`, `clamd`, `python-magic` or a ClamAV binding available; no malware database scan was claimed.
- URL reputation and domain-age providers are intentionally ports, not guessed vendors. Provider selection, API terms, data residency, privacy, false-positive handling, quotas and service-level behaviour remain deployment validation items. Until configured, URL verdicts remain non-clean and are quarantined.
- Redirect fetching is an injected port. Its contract requires the implementation to connect to the DNS-approved IP directly while preserving TLS SNI/Host validation. A generic HTTP client that performs a second independent DNS lookup is not accepted because it can reintroduce DNS-rebinding SSRF. No outbound URL fetching is enabled by default.
- Object storage must be private, encrypted at rest, deny public ACLs, enforce tenant-scoped server credentials and lifecycle deletion. The storage adapter is not connected to a live provider in this patch.
- Content scanning is bounded and deterministic, not a full parser or sandbox. Format-specific parser vulnerabilities, polyglot files, encrypted archives, password-protected documents, nested formats beyond configured depth and advanced obfuscation remain residual risk; unknown/unscanned content is not released.

## Modified/new files

- `backend/app/aisl/url_security.py`
- `backend/app/aisl/file_security.py`
- `backend/app/aisl/payload_security.py`
- `backend/app/aisl/malicious_content.py`
- `backend/app/aisl/quarantine.py`
- `backend/app/aisl/quarantine_store.py`
- `backend/app/aisl/runtime.py`
- `backend/app/aisl/service.py`
- `backend/app/aisl/__init__.py`
- `backend/app/db/models/aisl_quarantine.py`
- `backend/app/db/models/__init__.py`
- `backend/migrations/versions/20261210_0013_aisl_quarantine.py`
- `backend/app/aisl/policies/prompt7_malicious_content_v1.toml`
- `backend/tests/test_aisl_prompt7_url_security.py`
- `backend/tests/test_aisl_prompt7_file_security.py`
- `backend/tests/test_aisl_prompt7_payload_quarantine.py`
- `docs/aisl/PROMPT7_MALICIOUS_CONTENT_REPORT.md`
- `docs/aisl/PROMPT7_MANUAL_CHECKLIST.md`

## Review fixes applied on top of the delivered Prompt 7 code

1. **Migration chain.** Delivered migration was `0014` revising a non-existent `0013`; it is now `0013` revising `0012` (Prompt 6 audit). Postgres-only DDL (RLS, FORCE RLS, role grants) is dialect-guarded so SQLite test migrations and non-Supabase databases don't fail. `test_migrations.py` head is `0013`.
2. **Composition root crash.** `service.py`/`runtime.py` passed Prompt 4 collaborators (`canary_monitor`, `sensitive_detector`) to `AISLSecurityOrchestrator` / `AISLChatGate` constructors that do not accept them in the supplied project, which raised `TypeError`. They are now passed only to constructors that declare them (`_supported()`), so the root works with or without the Prompt 4 classes.
3. **File type spoofing.** A bare `RIFF` signature was mapped to `image/webp`, so any WAV/AVI named `.webp` could be CLEAN. Removed; only `RIFF....WEBP` is accepted.
4. **ReDoS in the payload scanner.** The `malicious_redirect` pattern had an unbounded optional prefix (`http://` repeated 140k times caused quadratic backtracking). Replaced with a linear pattern; test added.
5. **Path traversal** pattern did not match Windows `..\` (regex only matched `.\\`); fixed, plus double-encoded forms.
6. **Encoded payloads** (`%3Cscript%3E`, `&lt;script&gt;`) bypassed literal patterns; the scanner now also scans the URL/HTML-entity-decoded view.
7. **SQL false positives.** `--`/`#` at any line end and any `and x = 5` flagged ordinary text as SUSPICIOUS (→ quarantine). Now anchored to quote/paren/digit and same-value tautologies (`or 1=1`, `' or 'a'='a`).
8. **URL scanner:** decimal/hex/octal IPv4 hosts (`2130706433`, `0x7f.1`) are rejected explicitly; punycode (`xn--`) hosts are decoded before the mixed-script homoglyph check.
9. New tests: `tests/test_aisl_prompt7_review_fixes.py`.

## Verification status

Original author's run (not repeated here): **20 Prompt 7 tests passed**. The selected Prompt 7 + Prompt 5/6/AASF regression set passed **175 tests total**. Coverage includes private IP/metadata URL rejection, reputation and domain-age outcomes, redirect revalidation/limits, spoofed extensions, unknown types, executable uploads, AV unavailable/timeout/clean/malware responses, archive bombs, scripts/macros/path traversal, payload injection classes, tenant isolation, quarantine integrity and AASF-gated release. Python compilation, ORM registration and Alembic head checks also passed.

Migration `0013` is included but is not applied to any Supabase or production database. Live ClamAV, reputation, redirect-fetcher, object-storage and AASF release integrations require deployment configuration and validation. As previously requested, manual end-to-end checks are deferred until Prompt 14 has been implemented and the complete AISL architecture is assembled.

## Note on this verification pass

The review environment had no network, so `pydantic`/`pytest`/`sqlalchemy` could not be installed and the test suite was **not executed here**. Performed: full `compileall`, internal-import check, line-by-line review of all Prompt 7 modules, and standalone execution of the payload scanner, URL helpers and file-type detection (including a 140k-repetition ReDoS probe). Run `pytest backend/tests` locally and `alembic upgrade head` against a scratch database before merging.

Known limits worth remembering: antivirus is never run in this environment (ClamAV must be deployed); archive inspection is bounded and heuristic; legitimate all-Cyrillic domains containing Latin-lookalike letters are flagged by the confusable-character rule (fail-closed, may need an allowlist workflow); `SQLAlchemyQuarantineRepository` only flushes, so the caller must commit the session (otherwise a released state would not persist).
