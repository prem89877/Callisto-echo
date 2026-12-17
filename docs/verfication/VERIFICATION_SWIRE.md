# Database/API Verification and SWIRE: Problem 2, Prompt 2/7

Code: `backend/app/verification/`, `backend/app/swire/`.
Tests: `backend/tests/test_verification.py`, `backend/tests/test_swire.py`.

## 1. Verification architecture

`request -> query supporting sources (bounded) -> ownership, identifier, relationship and status
checks -> append evidence -> freshness -> decide`. A source declares in `supports` only the
operations its real API or portal has. No source adapter ships here, so nothing is assumed about
any provider. `VerifiedBookingPort` implements CCTDE's `BookingPort`.

## 2. Domain authority matrix

A = authoritative. Order is priority.

| Domain | Sources |
|---|---|
| booking_status | provider API (A), portal (A), confirmation email/SMS, user evidence |
| refund | payment gateway (A), provider API (A), portal (A), message, user |
| payment | payment gateway (A), portal (A), message, user |
| cancellation | provider API (A), portal (A), message, user |
| policy | official web (A), provider API (A), user |
| grocery_order | merchant API (A), portal (A), message, user |
| utility_bill | biller API (A), portal (A), message, user |

A payment gateway success is not proof that a biller marked a bill paid.

## 3. Booking-status hierarchy (I1)

1. Official provider API, only if it supports that individual lookup.
2. Authenticated booking portal (through NEIA).
3. Official confirmation email or SMS.
4. User-provided evidence.
5. `unknown` or `conflict`.

Priority orders the evidence; it never overrides a disagreement:

- Authoritative sources disagree: `conflict`.
- A message contradicts them: `conflict`, unless it is an older notice followed by a legal
  state change (confirmed, then cancelled).
- User evidence contradicts them: recorded; `conflict` if the check is consequential.
- Only messages or user evidence: `unverified`.
- A reference without a status is discarded.

## 4. Freshness (proposed defaults)

| Domain | Normal | Before an action |
|---|---|---|
| grocery_order | 2 min | 60 s |
| booking_status, payment, cancellation | 5 min | 60 s |
| utility_bill | 15 min | 60 s |
| refund | 1 h | 60 s |
| policy | 24 h | 1 h |

Stale observations are kept in `stale` and in the append-only `EvidenceStore`, never reported as
current. Call `verify(..., consequential=True)` again just before an action.

## 5. Failure handling

At most 2 attempts per source with a timeout; after 3 failed requests that source is skipped for
60 s. An outage or a "not found" never means the record does not exist. The engine changes no
task state (WORE owns it). `manual_retry_allowed` and `needs_human` tell the caller what next.
The breaker is in memory, per process.

## 6-7. SWIRE architecture, search and ranking (I3)

`Requirement -> up to 3 queries -> search API -> canonical URL dedupe -> relevance filter ->
rank (official, relevance, publication date) -> top 3 pages -> URL guard -> fetch or NEIA ->
AISL screen -> passages -> LLM extraction -> validation`.

Queries containing references, account numbers or emails are refused. Official domains are
configured by the application; none are hard-coded. A domain match says nothing about an
individual transaction. The cache port is optional; no vector index is built.

## 8. Targeted extraction

Only paragraphs that mention the wanted facts, at most 1500 characters per page. Each claim
needs a verbatim quote from a selected passage that contains the value.

## 9. Source attribution schema

[`swire_result.schema.json`](swire_result.schema.json): URL, host, retrieval time, publication
date, excerpt, fact and value, extraction status, verification status.

## 10. NEIA integration contract

`swire/neia.py`. `Navigator.open(url)` (NEIA owner; capability and AASF checks) then
`capture_and_inspect(targetId)`. A snapshot without `source_uri` is rejected, redirects are
re-checked, and the text is screened like any other page.

## 11. Evidence-to-claim mapping

| From | CCTDE evidence | Can support |
|---|---|---|
| Official, non-conflicting SWIRE claim | `official_web` | `retrieved` only |
| Unofficial or conflicting claim | none | nothing |

Verification results are consumed as typed results (for bookings, through `VerifiedBookingPort`).

## 12. JSON schemas

`verification_result`, `swire_extraction`, `swire_result` (`*.schema.json` in this folder).

## 13. Test scenarios

Booking priority and conflicts, superseded notices, unverified-only evidence, outage, not found,
staleness, ownership, forged source kind, breaker, evidence store failure, CCTDE adapter; SWIRE
ranking, identifier leakage, injection block, fabricated quote, conflicts, redirect, NEIA.

## 14. Acceptance criteria

- No conflict is resolved silently.
- No outage, missing record or stale value produces `verified`.
- Another user's record is never used.
- Every SWIRE claim has a URL, time and matching excerpt.
- Web content never supports a `verified` CCTDE claim.

## Completion report

- **Implemented:** verification engine, authority and freshness rules, SWIRE pipeline, schemas,
  CCTDE booking adapter and evidence mapping.
- **SWIRE status:** orchestration only. Search API, HTTP fetcher, extractor prompt, AISL guard
  and screen adapters are not written.
- **NEIA status:** contract and retriever written; `Navigator` adapter not written, not run
  against a browser.
- **Guard adapter note:** AISL `URLSecurityScanner` returns `UNKNOWN` without reputation and
  redirect providers. The adapter owner must decide that policy; block `MALICIOUS` and
  `SUSPICIOUS` at minimum.
- **Limitations:** conflicts compare normalised text, so "24 hours" and "24 hrs" conflict. A
  matching quote does not prove the model read it correctly (for example a negation). The
  summary is unverified. An unofficial page with a different value marks the official claim as
  conflicting too. A 6-digit PIN code in a query is refused. No persistent evidence store or
  migration.
- **For Prompt 3/7:** real adapters, a persistent evidence store, provider list with supported
  operations, official-domain configuration, confirmed freshness limits.
