# Incident plan

One page to follow when something looks wrong. Work top to bottom. Write down the time of every step
(a note on your phone is fine); it becomes the incident log in step 6.

**When to use it:** an alert you can't explain (health check, backup, weekly check, Cloudflare DDoS or
Security Insights), a key that may have leaked, a sign-in you didn't make, data that changed by itself,
or a report from someone else.

**When the phone rings:** the name of the check says what it is. `RED ALARM`: start at step 1 now. `orange alarm`:
read the email that explains it, within the hour. `guard is silent`: nobody is watching; check the status pages of
Cloudflare and Supabase, then `select mode, last_run_at from app_private.guard_state;`. `backup missing`: run
`gh workflow run backup.yml` and read its log.

## 1. Contain (first 15 minutes)

1. **Kill switch.** Cloudflare → your domain → Security → Security rules → **Kill switch: block all
   public functions** → turn it **on**. Every request to `api.<domain>` and `tools.<domain>` now gets 403.
   Check: `curl.exe -s -o NUL -w "%{http_code}" https://api.<domain>/health` → `403`.
2. **Lock the database.** The kill switch covers only our own addresses; the database has one of its own at
   Supabase. Supabase → SQL Editor → run `select app_private.guard_lock('why');` Every Data API request is
   refused at once, even with a valid key, and everyone is signed out. In `act` mode the guard does this by
   itself for the signs listed in `supabase/migrations/20261231120000_guard.sql`. See what it saw:
   `select * from app_private.guard_events order by id desc limit 20;`
   Open again (step 5): `select app_private.guard_unlock();`
3. **AI tools only.** `select app_private.guard_ai(false);` switches them off for everyone (`true` = on again). You can also
   disconnect the connectors: Claude → Settings → Connectors.
4. **Door key.** If a Worker secret may have leaked, replace it with no downtime: `npm run door-key -- --rotate`.
5. **Service accounts (only if the database itself may be misused).** Supabase → the project → Authentication →
   Users: delete or ban the service accounts (api-worker, ai-reader, ai-writer, admin-kit) you suspect. Their old
   tokens stop working within the hour (token lifetime).
6. **Backups keep running** (read-only role, locked bucket). Don't turn them off: they are your way back.

## 2. Look (what happened, how far it went)

- `audit.log` and `audit.ai_calls` in the Supabase SQL Editor (newest first).
- Supabase → Logs (Postgres, Auth, Supavisor), filtered on the role or user involved.
- Cloudflare → Security → Events, and Workers → each Worker → Logs → **Live** (real-time). Stored Worker
  logs are off on purpose (no personal data kept), so start the live view as soon as you suspect something.
- GitHub → Actions runs and the Security tab (secret scanning).
- Write down: first bad event, what was read or changed, which key or account was used.

## 3. Rotate

Use `docs/key-inventory.md` top to bottom: every key the attacker could have seen, then every key that
key protects. Rotate in the place listed, store the new value in the password manager, never in chat or
in the repo. Generated values only: letters and numbers, 32+ characters.

## 4. Restore (only if data was damaged or deleted)

Follow the restore drill in `checks/restore-drill-log.md`: newest good backup from R2 → decrypt with the
private key from the password manager → `pg_restore` into a new, empty database. **Then always re-create
the two RLS event triggers as `postgres`** (the SQL is in the drill log) and run the check query.
On a new project also run `alter role authenticator set pgrst.db_pre_request = 'gate.check'; notify pgrst, 'reload config';`:
a backup doesn't carry role settings, and without this line the gate (door key and lock) is off.
Recovery targets: lose at most 24 hours of data, back online within about 4 hours.

## 5. Recover

1. Fix the cause (a PR with its 7 checks, never a change made only in a dashboard). The deploy command
   only accepts the latest `main` with every check green, so undo a bad change with a PR that reverts it.
2. Turn the **kill switch off**. Check `/health` → `200`, then run the health check by hand:
   `gh workflow run health.yml`.
3. Reconnect the AI tools connectors.
4. Watch the next nightly backup and the next weekly check.

## 6. Afterwards (within a week)

- Add a dated entry to `checks/incident-log.md`: what happened, timeline, cause, what was rotated, what
  changed so it can't happen again.
- If personal data of other people was involved, check the notification duties that apply to the app
  (the app's privacy policy and local law) and get advice where needed.

## Practise

Run the kill-switch drill once a quarter, together with the restore drill: switch on, `/health` → 403,
switch off, `/health` → 200. It should take under a minute.
