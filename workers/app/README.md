# App Worker (customer pages)

The customer pages on **app.&lt;domain&gt;** (always a subdomain: the main domain stays free for a
business's marketing site, and its scripts never share an origin with the app). English and Spanish.

Views: sign in, 2-step code, create account, check your email, forgot password, choose a new
password (from the email link), and my account (name, language, 2-step on/off, change password,
recent activity, sign out). It signs out after 30 minutes without activity.

## Safety
- No secrets and no database access. The pages call the API Worker (`/auth/*`), which keeps the
  session in locked cookies (HttpOnly, Secure, SameSite=Strict) that page scripts can't read (S11).
- Strict headers on every file: scripts only from this site and Cloudflare Turnstile; the pages may
  only talk to this site and the API; no framing; no referrer (reset links carry a one-time token,
  which the page also removes from the address bar right away).
- Everything from the server is shown as plain text.

## Layout
- `src/index.js`: serves the files with the headers, and `/config.json` (API address + Turnstile site key, both public)
- `public/`: `index.html`, `app.css`, `app.js`, `favicon.svg`
- `test/app.test.mjs`: `npm run test:app`

## Settings
From `shell.local.json` via `scripts/deploy.mjs`: `domain` (gives `app.` and `api.` addresses), `turnstileSiteKey` and
`supportEmail` (shown on the locked-account page after a delete request).

## Step 7 additions
My account also has: People I look after (members), Linked accounts (invite, accept, end), and My data
(download as `my-data.json`, delete my account). After a delete request, or when a locked account signs
in, the page shows "the admin is checking this request; 3 days to restore" with the support address.

## Payments (Phase 8, optional module, OFF by default)
- `/config.json` says `"payments": true` only when `shell.local.json` turns payments on (deploy sets `PAYMENTS`).
- Then the account page shows **Purchases and plans**: prices, Buy / Subscribe (for me or a member I may pay
  for), what's active, my purchases, and **Manage cards, invoices and plans** (Stripe's portal).
- The page sends only the price key and a Turnstile token; it leaves only for `checkout.stripe.com` or
  `billing.stripe.com` (checked before leaving). The CSP still lets it talk only to itself and the API.
- `/pay/done` (Stripe's return address) shows "waiting for Stripe to confirm" and asks the API until the
  purchase appears; it grants nothing by itself (P4). `/pay` (cancel and portal return) opens the account.
