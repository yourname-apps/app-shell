# Admin kit

A small web page for owners and admins: **People** (add staff, give or take roles, deactivate),
**Roles** (create roles, and per AI table: read / add / edit / delete) and **AI activity** (who used
which AI tool on which table, and whether it was refused). English or Spanish.

- Lives on `admin.<your domain>`, behind a Cloudflare Access self-hosted app that lets in only the
  `staff-admins` group, signed in with GitHub or Google.
- The Worker checks the Access token itself on every request (signature, issuer, the app's AUD tag,
  expiry) before serving anything, so it stays closed even if the Access app were misconfigured.
- Writes are accepted only from this page (same Origin, JSON) and are checked again by the database:
  owner or admin only, nobody changes their own access, only an owner manages owners and admins,
  the last owner can't be removed. Every change is in `audit.log` with who made it.
- The database is reached only through the Data API with the admin kit's own service account
  (role `app_admin`), which can run the `api.admin_*` functions and nothing else.
- The page runs only its own script (CSP `script-src 'self'`, Trusted Types); everything from the
  server is shown as plain text. Nothing is loaded from other sites. The activity list never shows
  the values the AI read or wrote.
- Worker logs carry only a request id, the path, the status and a short reason.

## Layout
- `src/index.js`: Access check, rate limit, the small JSON API, security headers
- `src/access.js`: checks the Access token (`Cf-Access-Jwt-Assertion`)
- `src/db.js`: the admin service account's token and the `api.admin_*` calls
- `public/`: the page (`index.html`, `app.css`, `app.js`), served only after the Access check
- `test/admin.test.mjs`: offline tests (`npm run test:admin`)

## Settings
- From `shell.local.json` (via `scripts/deploy.mjs`): `domain`, `supabaseUrl`, `accessOidcBase`
  (its team address), `adminAccessAud`.
- Worker secrets: `SUPABASE_PUBLISHABLE_KEY`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`.

## Delete requests (Phase 7 step 7)
Tab "Delete requests": each request locks the customer's account at once. **Restore** works only in the
first 3 days, **Delete now** only after them (the database refuses otherwise); the customer is emailed
either way. Requests left 30 days are deleted by the API Worker's daily run. Below: the archive of
deleted customers (name and email only, admins only, forgotten after 2 years). Setting: `APP_ORIGIN` (var).

## Remember
Adding or removing a person here does not change Cloudflare Access: also add or remove their email
in the Access rule group (`staff` or `staff-admins`).

## Payments tab (Phase 8, optional module, OFF by default)
- Only when the deploy sets `PAYMENTS=true` (payments on in `shell.local.json`); otherwise `/api/payments`
  and `/api/prices/save` answer 404 and the page hides the tab.
- Read only: 30-day totals, active plans, the last 50 ledger lines (with the customer's name, admins only)
  and the last Stripe events. The price list can be kept here (`admin_price_save`, audited).
- Refunds and disputes are handled in the Stripe dashboard; the ledger records them when Stripe's event arrives.
