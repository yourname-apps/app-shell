# Grade: template v1.2

Date: 2026-12-29. Graded on the shell's test project, live. Method: the 9 / 10 checklist in the design doc
("App Shell — Security-First Design"): the score is 9 / 10 only when every row passes its test.
Previous grade: `grade-v1.1.md` (v1.1, Dec 25). v1.2 adds Phase 8, the optional payments module
(Stripe hosted Checkout and portal, signed events, access from events only, a restricted key).

**Result: 9 / 10.** The core rows and S1–S11 are unchanged since v1.1, and P1–P7 pass with the module on
in a Stripe sandbox (`checks/p8-payments.md`). With the module off (the template default) the deployed
API Worker holds no payment code, so an app without payments has the same attack surface as v1.1.
Home-server rows (H1–H7) are graded in Phase 9.

## Core rows

Unchanged since `grade-v1.1.md` (Dec 25). What Phase 8 touched, checked again Dec 29:

| Row | What changed | Result |
|---|---|---|
| C1 | No new database login; the payments code uses the API Worker's existing one-role account | PASS |
| C2 | Same pinned versions; Renovate updates (Wrangler 4.177, Supabase CLI 3.8.0) open, under 30 days | PASS |
| C4 | Live log through purchases, events and refusals: request id, method, path, status, reason only | PASS |
| L3 | Payment paths use the same app-origin-only rule as the account paths (Worker tests); `checks/p3-cross-site.ps1` unchanged | PASS |
| R1 | Every new payment table has RLS on (database tests) | PASS |
| R2 | gitleaks found nothing in Phase 8's commits; a fake key-shaped test value was renamed | PASS |
| R5 | Payment tables live in `app_private`; only `api` functions are exposed | PASS |
| M7 | Inventory: same 5 Workers and 2 cron runs; one new webhook destination in Stripe | PASS |

All other core rows: as in `grade-v1.1.md`.

## App foundation rows (Phase 7)

S1–S11 PASS, unchanged (`checks/p7-foundations.md`), with the two accepted risks of v1.1.

## Payment rows (Phase 8)

P1–P7 PASS: evidence in `checks/p8-payments.md`. Two confirmations wait for a live Stripe account
(SAQ A shown in Stripe; a real dispute alert by email); they are listed there as go-live checks and must
be done before any app takes real payments.

## Changed since v1.1

- New optional module `payments`: switch in `shell.local.json` (off by default) and in the database
  (`app_private.modules`, off by default). Off: Worker built without payment code, payment paths 404 / 403.
- `docs/edge-rules.md` section 1b: the 5 payment paths, added to the API allow-list only for apps with
  payments on.
- Customer page: "Purchases and plans" card and `/pay/done`; admin kit: Payments tab (read only, plus the
  price list). Both show nothing when the module is off.
- `CI worker-tests` now runs all API Worker tests (`npm run test:worker`).

## Known gaps (none blocks 9 / 10)

- From v1.1, still open: two 14-character service-account passwords (rotate before the first app);
  Supabase org-wide MFA enforcement needs Pro.
- Payments: the go-live checks above. The shell's tests used only a sandbox.

## Re-grade

Re-run this grade before the first real user of any app, before an app turns payments on with a live
Stripe account, and after any change to the Workers, the database roles or the edge rules.
