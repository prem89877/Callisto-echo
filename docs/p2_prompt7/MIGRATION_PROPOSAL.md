# Alembic 0027, UMCS idempotency claims (approved, implemented)

Status: approved by the project owner. Code: `migrations/versions/20261217_0027_umcs_idempotency_claims.py`
and `app/umcs/idempotency.py`. **Not applied to any live or staging database.** BBPS stays
inactive and no application path builds the guard yet. Claims have no foreign key to
`auth.users`, so deleting an account does not remove them.

## Original proposal

No existing UMCS table can enforce one claim per idempotency key. `action_intent_ledger` is
keyed by run, provider and parameter hash and is not owned by UMCS.

Table `umcs_idempotency_claims`: `user_id uuid`, `idempotency_key varchar(128)`,
`action_fingerprint char(64)`, `created_at timestamptz`; primary key (user_id, idempotency_key).
RLS by owner; the API role gets INSERT and SELECT only. Claims are never released.

Guard: insert and commit; success returns True, unique violation returns False, any other
database error raises so the partner is not called.

Also required on approval: update the single-head assertion in `tests/test_migrations.py`
(currently 0026), add a PostgreSQL concurrency test, add RLS SQL. Rollback: drop the table only
while BBPS is inactive.
