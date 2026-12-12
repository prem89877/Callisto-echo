-- Prompt 5: shared multi-worker AISL tool execution controls.
-- Apply using the backend database owner/service connection before enabling
-- ToolGateway(production_mode=True). Only digests are stored; no prompts, arguments,
-- credentials, or raw idempotency keys are persisted.

CREATE TABLE IF NOT EXISTS aisl_tool_execution_state (
    namespace VARCHAR(16) NOT NULL
        CONSTRAINT ck_aisl_tool_execution_state_namespace_valid
        CHECK (namespace IN ('idem', 'rate', 'budget')),
    key_hash VARCHAR(64) NOT NULL,
    window_start BIGINT NOT NULL,
    counter INTEGER NOT NULL DEFAULT 1
        CONSTRAINT ck_aisl_tool_execution_state_counter_positive CHECK (counter > 0),
    payload_hash VARCHAR(64),
    status VARCHAR(16) NOT NULL DEFAULT 'RESERVED'
        CONSTRAINT ck_aisl_tool_execution_state_status_valid
        CHECK (status IN ('RESERVED', 'COMPLETED', 'FAILED')),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT pk_aisl_tool_execution_state PRIMARY KEY (namespace, key_hash, window_start)
);

CREATE INDEX IF NOT EXISTS ix_aisl_tool_execution_state_expiry
    ON aisl_tool_execution_state (expires_at);

ALTER TABLE aisl_tool_execution_state ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON aisl_tool_execution_state FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON aisl_tool_execution_state FROM anon;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON aisl_tool_execution_state FROM authenticated;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON aisl_tool_execution_state TO service_role;
    END IF;
END $$;
-- If the API connects as a different backend role, grant it table access explicitly.
-- GRANT SELECT, INSERT, UPDATE, DELETE ON aisl_tool_execution_state TO <backend_role>;
