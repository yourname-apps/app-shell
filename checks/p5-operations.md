# Phase 5 exit tests: Operations

Date: 2026-12-22. Project: the shell's test project. Result: **PASS**.

Exit test from the design doc: the restore drill passes within 4 hours, R3 and R4 pass, and a test alert
reaches you.

| Test | Result | Evidence |
|---|---|---|
| Nightly encrypted backup | PASS | `backup.yml`: pg_dump as the read-only `backup_reader` → age (post-quantum key, age pinned by checksum) → R2 → read back and size-checked. First good run 51129762451 (443 kB). |
| R3: the backup token can't delete or overwrite backups | PASS | With the bucket-scoped token: delete and overwrite of a test object refused (`ObjectLockedByBucketPolicy`); the original still read `lock test v1`. 90-day bucket lock on all objects. |
| R4: restore drill within 4 hours | PASS | 35 minutes (12:10–12:44), newest backup restored into an empty database, counts identical to production, RLS on every app table. Details: `checks/restore-drill-log.md`. |
| A test alert reaches you | PASS | GitHub emails failed workflows. The health check run with `test_alert=true` and the first weekly check (ATTENTION, issue #33) both reached the inbox within a minute. |
| Health check from outside | PASS | `health.yml` every 6 hours: API health 200, AI tools metadata 200, `/mcp` 401, unknown paths 403 on both hosts. |
| Weekly security check | PASS | `weekly.yml` every Monday; first run correctly flagged the Phase 4 test refusals and service accounts (expected). |
| Incident plan and kill switch | PASS | `docs/incident-plan.md`; Cloudflare custom rule "Kill switch: block all public functions" exists and is off. Drill: on → 403 on both hosts, off → 200 / 401. |
| Key inventory | PASS | `docs/key-inventory.md`: every key, where it lives, what it can do, when to rotate. No values. |

## Found and fixed during this phase

- **Password in a URL leaked into a public log** (first backup run). The password had characters that
  break a connection URL; pg_dump's error printed part of it. The run and log were deleted, the password
  changed within 11 minutes, and logs showed it was never used. Fix (PR #29): the password is its own
  secret (`PGPASSWORD`, always masked whole) and the job refuses any URL that contains a password.
- **RLS event triggers are skipped by `pg_restore`** (restore drill). Supabase refuses superuser-owned
  event triggers on ordinary functions. Fix: re-create both triggers as `postgres` after every restore
  (in the drill log and the incident plan).

## Left running

Health check (every 6 hours), weekly check (Mondays), nightly backup, API and AI tools Workers, the database.

## At the end of the phase

The test project stays **awake**: Phase 6 (grading) started straight away and needs the live system.
The nightly backup stays **on**. Wrangler is **logged out**.
Pausing moves to the end of Phase 6: disable the backup first (`gh workflow disable backup.yml`), then
pause the project. The weekly check reports a disabled backup as INFO, not as a failure.

## When the test project is resumed after a pause

1. Resume it in Supabase and wait until it is healthy.
2. `gh workflow enable backup.yml`, then `gh workflow run backup.yml` and check it passes.
3. The next weekly check should show the backup as PASS again.
