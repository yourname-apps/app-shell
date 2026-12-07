-- =====================================================================
-- FIX: new functions must NOT be runnable by everyone (found by test 8 in step 6)
-- Postgres lets PUBLIC (every role) run every new function by default.
-- The per-schema rule in the roles migration can only ADD rights, never
-- remove that built-in default, so it did nothing. This global rule does.
-- From now on, every function created by the owner account is closed until
-- an app grants it to a specific role on purpose.
-- Note for apps: functions from extensions added later (for example
-- pgcrypto) are closed too; call them from your own security-definer
-- functions, or grant them explicitly.
-- =====================================================================
alter default privileges revoke execute on functions from public;

-- Close the functions that already exist in the shell's own schemas.
-- Direct grants stay as they are: app_write keeps api.undo, and the
-- sign-in service keeps the token hook.
revoke execute on all functions in schema api, app_private, audit from public;
