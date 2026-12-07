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
