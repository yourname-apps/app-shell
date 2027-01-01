# Jobs Worker

Runs work that shouldn't happen inside a web request: emails now; later exports, clean-ups and
an app's own jobs. It has **no web address** (no route, no custom domain, no workers.dev), so
nothing on the internet can call it. It wakes only for:

- **queue `jobs`**: runs each job. A temporary failure (email service down, rate limit) is retried
  with a growing wait (30 s, 1, 2, 4, 8 min). After 5 retries Cloudflare moves the job to `jobs-dlq`.
  A job that can never work (bad input, unknown type, refused by Resend) goes to `jobs-dlq` at once.
- **queue `jobs-dlq`**: each dead job becomes one alert email to `ALERT_EMAIL`, naming the job id,
  type and reason, never its contents (S4: nothing fails silently).
- **a daily Cron Trigger** (09:17 UTC): adds one `heartbeat` job, proving the queue still works.
- **every 5 minutes**: the watch (`src/watch.js`) reads the guard's alarms from the database, rings the
  owner's phone through Healthchecks.io and emails what each alarm means. It signs in as the service account
  `watch` (role `app_watch`), which can read alarm codes and nothing else. Setup: `docs/settings.md`, section 13.

## Email
- Sent through Resend from `MAIL_FROM` (the `mail.` subdomain verified in Resend), with the job id
  as the idempotency key, so a retry never sends the same email twice.
- Templates in `src/templates.js`, English and Spanish; every value is escaped; no images,
  no tracking, no remote content.
- Logs (S5) hold only the event, job id, type, attempt, wait and a fixed reason: never an address,
  a name, a subject or any content. Resend itself keeps sent emails for 30 days on its side.

## Adding a job type
1. Add a handler in `src/handlers.js` (throw `PermanentError` for input that can never work).
2. Add tests in `test/jobs.test.mjs`.
3. Whoever adds the job needs a producer binding to the `jobs` queue (see `workers/admin/wrangler.jsonc`).

## Settings
- Var: `APP_NAME` (in `wrangler.jsonc`), `MAIL_FROM` (from `shell.local.json` `mailFrom`, default
  `no-reply@mail.<domain>`), optional `ALERT_LANG` (`en` or `es`).
- Var `SUPPORT_EMAIL` (from `shell.local.json` `supportEmail`): named in the delete emails.
- Worker secrets: `RESEND_API_KEY` (sending-only key for one domain), `ALERT_EMAIL`;
  for the watch also `SUPABASE_PUBLISHABLE_KEY`, `WATCH_EMAIL`, `WATCH_PASSWORD`, `DOOR_KEY` and, last, `HC_PING_KEY`.
- Job type `owner_email`: owner-only templates (`owner_delete_reminder`), always to `ALERT_EMAIL`.
- Every email's HTML says its language (`<html lang="en|es">`), so mail apps don't offer to translate it.

## Tests
`npm run test:jobs` (offline, nothing to install).
