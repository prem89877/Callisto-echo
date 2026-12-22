# CIMS registries, LLM gateway and Google gateway (CM3, CM4, CM5)

Everything here is off by default. The repository has no verified LLM adapter and no Google
configuration, so no provider endpoint, scope, quota, limit or price is defined.

## LLM provider setup
1. Register the provider and take it through onboarding to `active`.
2. Store the platform credential with the Central Authentication Manager.
3. Configure CM6 limits for operation `llm.generate` from provider documents.
4. Register the model (`LlmModelRegistry`); limits need `limits_source_ref`. Set `available`.
5. Implement `LlmProviderAdapter` from official docs and pass it to `LlmGateway`.
6. Wire the AASF `AuthorizationPort` and AISL `ModelSecurityPort`.

One attempt per call, no model fallback. Use a new `request_id` for each attempt.
A timeout is `uncertain` in the ledger because the provider may have billed it.
The prompt check catches the active key and common key shapes; it is not a DLP (AISL).

## Google setup
1. From official Google documentation, build a `GoogleServiceConfig` per required service
   (operations, scopes, side effects, `source_ref`, `enabled=True`) and a `GoogleAdapter`.
2. Register a `TokenRefresher` for that `provider_id` in `CentralAuthManager`.
3. Store the OAuth client and user grants; configure CM6 quotas per operation.
4. Wire AASF authorization.

TOME and SREM use `GoogleOperationPort`; they must not hold Google tokens.

## Drive evidence references
`LegalEvidenceRefs` stores a bare Drive file id only, and only when the deployment passes
`drive_configured=True`. It does not verify the file or change legal status.

## Not included
HTTP endpoints, application start-up wiring, real adapters, Admin UI, automatic retries.
