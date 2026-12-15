# NEIA Integration: Step 0 design (code se pehle)

Status: **PROPOSAL, tumhare jawab ka intezaar hai** (neeche "Mere sawal"). Step 4-5 abhi shuru nahi.

## Repo mein kya mila (padha, chalaya nahi)
- `NEIABridge` ek child Node process chalata hai (`neia/src/bridge/server.ts`) aur ek hi `session.start(userId, profileId)` rakhta hai. Matlab **ek bridge = ek user = ek browser session**.
- `backend/Dockerfile` mein Node/Chrome nahi hai, aur `local_browser_policy.py` ke mutabiq browser profile (cookies, login) **sirf user ke device par** rehta hai. Isliye bridge cloud lifespan mein nahi chalega.
- `NEIABridge` ka abhi koi production caller nahi hai.
- AASF: `POST /aasf/approvals` (request), `GET /aasf/approvals/{id}`, `POST /aasf/approvals/{id}/{decision}` (user decide karta hai, `SensitiveUserDep` / aal2), `DatabaseApprovalProvider` (`approval_for`, `consume`) aur `signing.py`. Sab token-derived `user.id` aur `UserDbSessionDep` par.
- Audit: `app.security.audit.record_access(session_factory, user_id=UUID, ...)` apni transaction aur RLS user context ke saath, `False` lautata hai.
- **CIMS capability review record ka koi data model, table ya migration nahi hai** (latest migration `0024`). `CIMSProviderRegistry` sirf execution binding hai.

## Proposed process model: local companion agent
| Sawal | Jawab (proposal) |
|---|---|
| Bridge kaun banayega? | User ke device par chalne wala **NEIA local agent** (Python + Node 22.6+ + Chrome). Wahi `NEIABridge` ka ek instance banata hai, ek signed-in user ke liye. Cloud FastAPI bridge nahi chalata. |
| `user_id` kahan se? | Cloud side par hamesha **verified Supabase JWT** se (`CurrentUserDep`). Agent apne request body mein `user_id` bhejta hai to bhi cloud use ignore karta hai. Local agent bridge ko `start_session(user_id_from_login, profile_id)` deta hai, aur `profile_id` `browser_profiles` API ka owned profile hona chahiye. |
| DB session kahan se? | Sirf cloud mein (`UserDbSessionDep` / `record_access`). Local agent ke paas DB credential nahi hoga. |
| Handlers kaise? | Local agent ke handlers patle HTTPS clients hain: `capability_handler` -> cloud endpoint jo `ReviewedCapabilityHandler` chalata hai; `aasf_handler` -> existing AASF approval endpoints; `audit_sink` -> cloud audit endpoint jo `record_access` use karta hai. Authority cloud mein rehti hai, agent mein nahi. |
| User ko approval kaise dikhega? | Callisto web app mein pending approval (`GET /aasf/approvals/{id}`), user wahin approve/deny karta hai. `request_approval` receipt `pending` lautata hai, `verify_receipt` sirf `approved` + signature valid par true. |
| Handoff (CAPTCHA/OTP/login) kaise dikhega? | `handoff.notice` local agent ko milta hai; user usi Chrome window mein kaam karta hai. Web app mein status dikhana optional hai aur sawal 4 mein hai. Koi OTP/password value kisi message mein nahi jaati (BRIDGE.md ka rule). |
| Shutdown? | Agent band hone par `async with NEIABridge` bahar nikalta hai: stdin band, child browser band karta hai. |

Option B (server-side browser, alag worker image mein Node+Chrome) possible hai, lekin user ke login sessions cloud par chale jaate hain aur `local_browser_policy.py` ka "profile sirf device par" rule toot'ta hai. Recommend nahi karta.

## Mere sawal (in par Step 4-5 aur real use rukte hain)
1. **Topology**: local companion agent (upar) theek hai, ya server-side browser chahiye?
2. **Review records**: kaun banayega aur approve karega (admin endpoint, ya sirf migration/seed)? Neeche wala table proposal theek hai?
3. **Freshness**: kya review ki max age hoti hai? Filhaal `review_status` ki values `reviewed | pending | expired` hain (`neia/src/security.ts`); "expired" kaun set karega (job, ya manual)?
4. **Handoff UI**: sirf local Chrome window, ya web app mein bhi notice?
5. **Agent auth**: local agent ko cloud se kaise login karwana hai (user ka Supabase session token device par)? Naya device-binding flow chahiye to batao.
6. **AASF grant**: `POST /aasf/approvals` har approval se pehle ek `aasf_authorization_grants` row maangta hai jo `(run_id, step_id, target)` se match kare. NEIA ka `requestId` action ke waqt banta hai, to pehle se grant bana hi nahi sakta. Step 2 mein maine grant check **nahi** lagaya: gate sirf user ka aal2 approval hai (signed, ek baar, request content se bandha). Kya yeh theek hai, ya NEIA ke liye alag grant model chahiye (jaise run-level grant)?
7. **Action catalog**: `ACTION_CATALOG` mein `neia.click` jaisi actions nahi hain, to `classify_action` sabko `CRITICAL / unknown_action` dikhata hai (conservative; standing approval kabhi nahi). Kya NEIA actions ko catalog mein daalna hai, ya sab CRITICAL theek hai?
8. **`run_id`**: handler ek `run_id` ke saath banta hai (Step 4 mein per user session/run). Kaun sa run_id use hoga (naya `neia:<uuid>` per session, ya existing WORE run)?
9. **Audit outcome**: `audit_logs.outcome` ke 3 hi allowed values hain (`success | denied | error`). NEIA ka `pending` (approval requested, human step required) maine `denied` map kiya (action abhi chala nahi); asli value `details.neia_outcome` mein hai. Theek hai, ya `pending` ke liye alag value/column chahiye (migration)?

## Ek existing gap (code mein mila, badla nahi)
`NEIABridge._capability` har decision par `validate_cims_decision` chalata hai, aur woh `human_steps` khali na ho to `CIMS_HUMAN_STEP_REQUIRED` raise karta hai. Reply mein sirf `code` jaata hai, steps nahi. Isliye BRIDGE.md ka "CIMS decision ke `humanSteps` se handoff shuru" wala raasta bridge ke through steps shayad nahi pahunchata. Yeh Step 4 se pehle confirm karna hai; abhi koi change nahi kiya.

## Step 1: CIMS capability handler (code maujood)
- `backend/app/neia/capabilities.py`: `CapabilityReview` (record), `CapabilityReviewStore` (Protocol, ek method `reviews_for_origin(origin)`), `ReviewedCapabilityHandler` (signature `async (origin, operation) -> camelCase | None`).
- Rules: origin normalize; sirf `review_status == "reviewed"` record; unknown/ambiguous (2+ reviewed) record, galat form ka record, operation `allowed_operations` mein nahi ya `restricted_operations` mein, store error, store timeout (8 s, Node ke 10 s se pehle) = `None`. Error ka text log nahi hota, sirf type.
- Handler `manual_only` / `human_steps` wale reviewed record ko return karta hai; unhe bridge ka `validate_cims_decision` deny karta hai. Handler apne aap policy decide nahi karta.
- **Abhi koi real store nahi hai**, isliye production mein handler register karne par har lookup `None` aayega (sab deny). Yeh jaan-boojh kar hai.

### Proposed review record (sirf proposal, migration nahi likhi, Supabase par kuch nahi chala)
Table `cims_capability_reviews` (global, user-scoped nahi; padhna sirf backend service role se, RLS mein user ko seedha access nahi):

| Column | Type | Note |
|---|---|---|
| `id` | uuid pk | |
| `provider_ref` | text | `cims:...` pattern (`CIMSProviderBinding` jaisa) |
| `origin` | text | normalized `scheme://host[:port]` |
| `automation` | text | `allowed / manual_only / prohibited / restricted / unknown` |
| `route` | text | `api / browser / manual / unsupported` |
| `allowed_operations`, `restricted_operations`, `required_authentication`, `human_steps`, `limitations` | jsonb (list of text) | |
| `policy_reference` | text null | |
| `review_status` | text | CHECK `reviewed / pending / expired` |
| `reviewed_at` | timestamptz null | |
| `reviewed_by` | uuid null | admin user |

Constraints: unique partial index on `origin` where `review_status = 'reviewed'` (ek origin par ek hi reviewed record; handler bhi 2+ par deny karta hai). Koi seed row nahi: har provider/origin tum review karke daaloge.

## Step 2: AASF handler (code maujood)
- `backend/app/neia/approvals.py`: `NEIAApprovalHandler(backend, user_id=, run_id=, signing_key=)` with `request_approval(request)` aur `verify_receipt(receipt, request)`. Naya table/migration nahi; existing `aasf_approval_records`, `signing.sign/rejection_reason`, `approval_store.consume` reuse.
- `backend/app/neia/approvals_db.py`: `DatabaseApprovalBackend(session_factory, user_id, signing_key)`. Har call apni chhoti session mein, `attach_user_context` ke saath (RLS), `create_request` / `get_request` / `DatabaseApprovalProvider.consume`.
- Mapping: `run_id` = handler ka run, `step_id` = NEIA `requestId`, `action` = `neia.<action>`, `target` = normalized origin, `parameters` = `{targetFingerprint, risk, summary}` (summary redact + 200 char cap, kyunki yeh page se aaya text hai aur user ko approval screen par dikhta hai). AASF fingerprint in sab par bandha hai.
- `request_approval`: pehle `(user, run, requestId)` dhoondhta hai. Nahi mila to naya PENDING banata hai (user web app mein approve/reject karta hai). Mila to status ke hisaab se receipt: `pending`, `approved` (signature + expiry theek), `expired`, baaki sab `denied` (REJECTED, REVOKED, CONSUMED, SUPERSEDED, galat signature). Same `requestId` par alag content = `AASF_RECEIPT_MISMATCH`.
- `verify_receipt`: `approvalId` plain UUID hona chahiye (`standing:` wala id reject, taaki standing path na khule); `decision`, `requestId`, `targetFingerprint`, `authorizationRef`, `expiresAt` receipt/row/request teeno se match; phir `rejection_reason` (status APPROVED, HMAC, user, run, step, action, target, parameters, expiry); tab hi `consume()` (ek baar, replay deny).
- Signing key missing ya 32 char se chhoti: request par `AASF_SIGNING_KEY_MISSING`, verify par `False`. Backend error ya 8 s timeout: exception, bridge deny karta hai.
- `authorizationRef` = `aasf:approval:<id>` (sirf reference, signature kabhi receipt mein nahi). `policyVersion` = `aasf-approval-store/1` (mechanism ka naam; AASF mein koi policy version constant nahi mila).
- `approvedAt` receipt mein nahi hai: AASF ke paas approve hone ka timestamp column nahi hai (sirf `issued_at`), aur maine banaya nahi.
- Ek approval consume hone ke baad wahi `requestId` dobara approve nahi hota; action dobara chalani ho to naya `requestId` + naya approval. Agar verify ke baad dispatch fail ho to bhi approval kharch ho chuka hota hai (fail closed).

## Step 3: audit sink (code maujood)
- `backend/app/neia/audit_sink.py`: `NEIAAuditSink(session_factory, user_id)`, ek instance = ek user. Signature `async (event) -> None`. Naya table/migration nahi; `audit_logs` mein `record_access` se likhta hai (apni transaction, `attach_user_context`, RLS).
- `user_id` hamesha constructor se (verified login), kabhi event se nahi. Event mein `userId`/`user_id` ho to bhi ignore.
- Mapping: `action` = `neia.<category>`, `resource_type` = `neia_browser_event`, `resource_id` = event id, `request_id` = correlationId (64 char column ke liye cut; poora `details.correlation_id` mein), `outcome`: allowed/resumed -> success, blocked/pending -> denied, failed -> error.
- Allowlist: category aur outcome fixed enum; reasonCode, operation, correlationId, id strict pattern (`[A-Za-z0-9_.:-]`); origin normalize hoke (path/query/fragment hat jaate hain). Pattern fail hone par raw text nahi, `INVALID` likha jaata hai. Unknown category/outcome ya object nahi: `neia.invalid_event` row (outcome error), raw value nahi.
- Event `details` default mein gir jaate hain. Sirf `targetType` allowed (NEIA ke session events ki ekmatra detail key) aur value ek chhota identifier ho tabhi. Typed text, OTP, password, token, cookie, page content ka koi raasta nahi.
- `record_access` ka `False` (ya non-True), exception, ya 8 s timeout: warning log (sirf wajah ya exception type, text nahi) aur `sink.failed` counter badhta hai. Action kabhi nahi rukta.
- Limitation: bridge audit events fire-and-forget bhejta hai aur shutdown par 2 s tak intezaar karta hai, isliye shutdown ke waqt ke kuch events kho sakte hain.

## Baaki steps
Step 4 (wiring), 5 (dev flags) aur end-to-end tests abhi nahi kiye. Step 4 ka design upar ke sawalon ke jawab par depend karta hai.
