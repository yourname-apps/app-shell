# API Worker

The public back end (forms and app routes), on Cloudflare Workers.

- Every public request passes Cloudflare's firewall, Turnstile and rate limits first.
- Reaches the database only through the Data API, with a short-lived token for one role.
- Accepts requests only from the app's own domains (CORS allowlist).

## Layout
- `src/index.js`: routing, `/health`, the sample form, the daily run
- `src/auth.js`, `src/hibp.js`: customer accounts and the leaked-password check
- `src/hook.js`: Supabase's Send Email hook
- `src/payments.js`, `src/payments-off.js`: the payments module, and what replaces it when it is off
- `test/`: `npm run test:worker` (forms, customer accounts, payments on and off)
- `wrangler.jsonc`: Cloudflare settings; `scripts/deploy.mjs` adds your own values

## Secrets
Names only, never values: `SUPABASE_PUBLISHABLE_KEY`, `SERVICE_EMAIL`, `SERVICE_PASSWORD`,
`TURNSTILE_SECRET`, `SEND_EMAIL_HOOK_SECRET`. With payments on, also `STRIPE_KEY` and `STRIPE_WEBHOOK_SECRET`.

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

## Linked accounts and my data (Phase 7 step 7)
- Members (people with no login, such as a child): `/auth/members`, `/auth/members/add|update|remove`.
  The database shows and changes only members the customer has an active link to (S8).
- Adult links: `/auth/links`, `/auth/links/invite|respond|end`. An invite to an address with no account
  answers `no_account` so a typo is caught; the database caps this at 10 such answers per customer per
  day, after which every invite is refused until the next day (accepted risk on S9).
  A link starts only when the invited adult accepts; either side can end it at once.
- `/auth/export`: password (+ 2-step code) → the customer's own data and their members' as JSON,
  straight to the browser. Nothing is stored or emailed (S10).
- `/auth/delete`: password (+ 2-step code) → the account is locked and every session ends; an
  admin restores (first 3 days) or deletes (after them) in the admin kit (S10).
- A sign-up with a taken address gets the usual answer; the owner of the address gets one email
  ("someone tried to sign up"), at most one an hour.
- Daily run (Cron Trigger `41 10 * * *`, `scheduled`): ends invites older than 7 days, deletes
  requests left 30 days (and emails those customers), clears archive entries older than 2 years,
  and emails the owner a count of requests waiting 7 days or more.
- New paths must also be added to the edge allow-list: see `docs/edge-rules.md`.

## Payments (Phase 8, optional module, OFF by default)
- Switch: `"payments": { "enabled": true }` in `shell.local.json` (and `"live": true` only in a real app's
  production). `scripts/deploy.mjs` then points `#payments` at `src/payments.js`; otherwise at
  `src/payments-off.js`, so **the deployed Worker contains no payment code** and the paths answer 404.
  The database side is switched separately, once per project, in the SQL editor:
  `select app_private.module_set('payments', true);`
- Customer routes (signed in, same checks as every `/auth/*` call): `GET /auth/pay/prices`,
  `GET /auth/pay/mine`, `POST /auth/pay/checkout { price, member?, adult?, turnstile }`,
  `POST /auth/pay/portal`. The browser sends only the app's price key; the Stripe price comes from the
  database (P3). Customers pay and manage cards only on Stripe's hosted pages (P1).
- `POST /hooks/stripe`: Stripe's events. Signature (HMAC-SHA256 over `t.body`, 5-minute window) is
  checked before anything else; events from the other mode (live vs sandbox) are refused; the database
  records each event once and only then changes access (P2, P4).
- Secrets (Worker secrets, never in the repo): `STRIPE_KEY` = a **restricted** key (`rk_…`) with only
  **Checkout Sessions: Write** and **Customer portal: Write** (add a permission only if the key's request
  log shows a refusal; **Refunds: None**, P5), `STRIPE_WEBHOOK_SECRET` = the endpoint's signing secret
  (`whsec_…`). Var: `STRIPE_LIVE` (set by the deploy script).
- Stripe events to send to the endpoint: `checkout.session.completed`, `checkout.session.async_payment_succeeded`,
  `checkout.session.expired`, `customer.subscription.created`, `customer.subscription.updated`,
  `customer.subscription.deleted`, `invoice.paid`, `charge.refunded`, `charge.dispute.created`.
- Edge allow-list: add `/auth/pay/*` and `POST /hooks/stripe` only for apps with payments on
  (`docs/edge-rules.md`).
