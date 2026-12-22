# Restore drill log

Checklist row R4: a backup only counts once it has been restored. Target: back and checked in under 4 hours.
Run this drill again after any change to the backup job, and at least once a quarter.

## Drill 1 · 2026-12-22 · PASS

| | |
|---|---|
| Who | Repository owner, on the laptop (Windows, Docker Desktop) |
| Backup used | `backups/2026/12/backup-2026-12-22T175911Z.dump.age` (443,459 bytes, made by the nightly job, run 51129762451) |
| Archive | custom format, gzip, 687 entries, Postgres 17.12, pg_dump 17.12 |
| Restored into | new empty database `restore_drill` (template0) in the local Supabase stack |
| Start | 12:10:05 (America/Los_Angeles) |
| End | 12:44:36 |
| Time taken | **35 minutes** (target: under 4 hours) |

### Steps

1. Downloaded the newest backup from R2 with the backup token (hidden prompts, cleared right after).
2. Decrypted with the post-quantum age private key from the password manager. The key file existed only while age ran; clipboard cleared.
3. `pg_restore --list` read the archive header correctly.
4. `pg_restore` as `supabase_admin` into `restore_drill`: 4 errors, all expected (below). Every table, row and policy restored.
5. Re-created the two RLS event triggers as `postgres` and proved a new table gets RLS by itself.
6. Compared counts with production (shell-test).
7. Dropped `restore_drill`, deleted every plain copy, stopped the local stack.

### Expected errors and the fix (do this after every restore)

`pg_restore` runs as a superuser, and Supabase refuses superuser-owned event triggers that run functions owned by an ordinary role. So these two are skipped:

- `app_rls_auto_enable` -> `app_private.rls_auto_enable()` (ours: switches RLS on for every new app table)
- `ensure_rls` -> `public.rls_auto_enable()` (Supabase's own)

Fix, run as `postgres` on the restored database:

```sql
drop event trigger if exists app_rls_auto_enable;
create event trigger app_rls_auto_enable on ddl_command_end
  when tag in ('CREATE TABLE', 'CREATE TABLE AS', 'SELECT INTO')
  execute function app_private.rls_auto_enable();
drop event trigger if exists ensure_rls;
create event trigger ensure_rls on ddl_command_end
  when tag in ('CREATE TABLE', 'CREATE TABLE AS', 'SELECT INTO')
  execute function public.rls_auto_enable();
```

Result: both triggers owned by `postgres`, enabled; a new test table got RLS on by itself (`t`).

### Checks: production vs restore

| What | shell-test | restore |
|---|---|---|
| app_private.sample_items | 2 | 2 |
| app_private.service_accounts | 3 | 3 |
| audit.log | 10 | 10 |
| audit.ai_calls | 19 | 19 |
| auth.users | 3 | 3 |
| migrations | 9 | 9 |
| app tables without RLS | 0 | 0 |

### Lessons

- The trigger fix above is part of every restore, not optional: without it, new tables in a restored database would not get RLS by themselves.
- In PowerShell, SQL goes into a file first (here-string), never pasted at the prompt.
