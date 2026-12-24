# API Worker

The public back end (forms and app routes), on Cloudflare Workers.

- Every public request passes Cloudflare's firewall, Turnstile and rate limits first.
- Reaches the database only through the Data API, with a short-lived token for one role.
- Accepts requests only from the app's own domains (CORS allowlist).

## Layout
- `src/`: code, one file per route
- `test/`: tests for this Worker only
- `wrangler.toml`: Cloudflare settings (added in Phase 3)

## Secrets
Listed here by name only, never their values. None yet.

## Customer accounts (Phase 7 step 6)
- `src/auth.js`: `/auth/*` for the customer pages on app.<domain> only (sign-up, confirm, sign-in,
  2-step, sign-out, my account, forgot / reset / change password). Sessions live in locked `__Host-`
  cookies; idle 30 minutes = signed out; passwords 12–72 characters and checked against Pwned
  Passwords (`src/hibp.js`, only 5 characters of the hash leave); Turnstile and rate limits on
  sign-up, sign-in and reset; staff and service accounts can't sign in here; every event is written
  to the sign-in history (`api.customer_event`), never a password, code or token.
- `src/hook.js`: `POST /hooks/send-email`, Supabase's signed Send Email hook. Our own EN/ES emails
  with links to app.<domain>, put on the jobs queue. Wrong or old signatures are refused.
- Extra settings: `APP_ORIGIN` (var), `SEND_EMAIL_HOOK_SECRET` (secret), `JOBS` (queue),
  `AUTH_LIMITER` and `SIGNIN_LIMITER` (rate limits).
