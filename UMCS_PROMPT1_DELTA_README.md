# CALLISTO ECHO — UMCS Prompt 1 Delta

This archive combines the Prompt 1 implementation delta with the updated UMCS manual checklist.

## Migration execution gate

Do not run the consolidated UMCS Supabase migrations after Prompt 1 alone. Complete all 10 UMCS architecture prompts first. After Prompt 10 is complete, use Claude in Termux with the configured MCP connection to Supabase to review and run all pending UMCS migrations in the correct order, then verify migration history, schema objects, RLS policies, pgvector setup, indexes, and constraints. Record actual execution and verification results in the manual checklist. Do not mark unexecuted steps as complete.

Production migration execution requires explicit authorization and the intended Supabase project must be confirmed before running anything.
