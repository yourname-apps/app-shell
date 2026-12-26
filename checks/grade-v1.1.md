# Grade: template v1.1

Date: 2026-12-25. Graded on the shell's test project, live. Method: the 9 / 10 checklist in the design doc
("App Shell — Security-First Design"): the score is 9 / 10 only when every row passes its test.
Previous grade: `grade-v1.md` (v1.0, Dec 22). v1.1 adds Phase 7, app foundations: staff roles, staff sign-in,
the admin kit, email and background jobs, customer accounts, linked accounts, download and delete.

**Result: 9 / 10.** Every core row passes again, and the new rows S1–S11 pass (`checks/p7-foundations.md`),
two of them with an accepted risk (below). Payment rows (P1–P7) are graded in Phase 8 and home-server rows
(H1–H7) in Phase 9, when those optional modules exist; they are off, so they add nothing to attack today.

## Core rows (re-checked Dec 25 unless a date says otherwise)

| Row | Test that proves it | Result | Evidence |
|---|---|---|---|
| C1 public endpoints as superuser | No app connection logs in as owner | PASS | Live sessions: apps only as `authenticator` (Data API, one-role tokens); `postgres` only for Supabase's own pg_net worker and the SQL editor; `supabase_admin` and `pgbouncer` are Supabase internals |
| C2 outdated software | Weekly check shows no version older than 30 days | PASS | `weekly.yml` row C2 = PASS; Renovate pins every version (Wrangler 4.177 and Supabase CLI 3.8.0 updates open, under 30 days) |
| C3 owner-level AI token | A disallowed action fails | PASS | Phase 4 (`checks/p4-ai-tools.md`); Phase 7: AI tools sign in per staff member, with role grants per table (S1) |
| C4 personal data copied around | After a test submission, logs and alerts hold no personal data | PASS | Live log of the API Worker during a sign-up with a probe name, a probe address and a test passphrase: only request id, method, path, status and reason; none of the three appeared. Email logs: S5 |
| C5 forms can be abused | A scripted burst of 100 is blocked | PASS | Two runs: 81 / 79 stopped at the edge (429), the rest refused by the Worker (429 or 403 Turnstile); **0 saved, 100 of 100 refused**. See "Changed since v1.0" |
| M1 unencrypted database link | A connection without SSL is refused | PASS | Dec 22 (`ESSLREQUIRED`); Phase 7 added no database connection (the new Workers use the Data API) |
| M2 connector rules | Settings checked in each review | PASS | Reviewed Dec 22; the Phase 7 changes were checked live Dec 23: two AI tools connectors (full and read-only, the read-only one reports no write rights), staff sign-in through Access |
| M3 link-shared files | An unsigned link is refused | PASS | No storage buckets (Dec 22); Phase 7 added no file storage. Downloads go straight to the page, nothing stored or emailed |
| M4 health data readable by AI | An AI read returns masked values | N/A in the shell | The empty shell stores no health data; every app that does must pass M4 before launch |
| M5, M6 account grants | Review date logged | PASS | Reviewed Dec 22 (next review due before the first app) |
| M7 legacy workflows | The repo is the full inventory | PASS | The repo's 4 workflows; 5 Workers (API, AI tools, jobs, customer page, admin kit) with 2 daily cron runs; 2 queues (jobs, jobs-dlq); no Edge Functions, no scheduled database jobs |
| L1 unknown admins | Admin list matches the access list | PASS | Dec 25: GitHub org (one owner, 2FA; repo has 0 collaborators), Cloudflare (one Super Administrator, 2FA: security keys + app), Zero Trust (groups staff-admins and staff, 3 policies), Supabase (one owner), Resend (one admin, MFA) |
| L2 long-lived tokens | An expired token is refused | PASS | Dec 22 (`PGRST303 JWT expired` after 1 hour); customers: 1-hour access tokens and 30-minute idle sign-out (S11) |
| L3 open CORS | A request from another site fails | PASS | `checks/p3-cross-site.ps1` 5 / 5 |
| No backups | Restore drill timed and logged | PASS | 35 minutes (Dec 22, `checks/restore-drill-log.md`); nightly backups checked by `weekly.yml` |
| Nobody notices an attack | A test alert reaches you | PASS | Phase 5 (`checks/p5-operations.md`); Phase 7: the failed-job alert email arrived (S4) |
| Never checked from outside | Scan report with no High findings | PASS | OWASP ZAP baseline on api., app., tools.: **0 failures, no High**. SSL Labs: app. A+, admin. A+ (after HSTS; A before). DNSSEC: whole chain secure (DNSViz) |
| R1 table without RLS | Fails the build | PASS | Phase 2; every Phase 7 table has RLS on (database tests) |
| R2 secret in a commit | A test key is blocked | PASS | Phase 2 (gitleaks before commit and in CI) |
| R3 backups deleted | The backup token can't delete a file | PASS | Dec 22 (`ObjectLockedByBucketPolicy`) |
| R4 Supabase gone | Back within about 4 hours | PASS | Restore drill, 35 minutes |
| R5 raw tables from outside | A raw-table request is refused | PASS | Dec 25 with the publishable key: `app_private` → `PGRST106` (only `api` exposed); `members` in `api` → `PGRST205` |

## App foundation rows (Phase 7)

S1–S11 all PASS: evidence in `checks/p7-foundations.md`.

## Accepted risks (owner decisions)

1. **S9, invite check.** A signed-in customer inviting an adult learns whether that address has an
   account (so typos are caught). Capped at 10 "no account" answers per customer per day (UTC), then all
   invites are refused until the next day. Sign-up gives the same answer whether or not an address is taken.
2. **S10, deletion archive.** Name and email of a deleted customer stay in an admin-only archive,
   cleared after 2 years. Everything else is removed or anonymized.

## Changed since v1.0

- **C5 pass rule.** `p3-c5-burst.ps1` used to also ask for 90 or more 429 answers. How many the edge's
  10-second window catches depends on timing (90 in Phase 3, about 80 now); the rest reach the Worker and
  are refused there. The row's test is "a burst of 100 is blocked", so the script now passes when nothing
  is saved, all 100 are refused and the edge acted. Neither the edge rule nor the Worker changed.
- **S7 graded on the Dec 24 proof.** The second test customer was deleted in the S10 test on Dec 25,
  so the owner accepted the Dec 24 live proof plus the database tests (own rows only).
- **HSTS for the whole domain** (Cloudflare, 6 months, subdomains, no preload; `docs/edge-rules.md`
  section 5). Closes the v1.0 gap "Cloudflare's HSTS switch"; `health.yml` now fails if it goes missing.
- `health.yml` also checks the customer page, the admin kit's Access redirect and the account paths at
  the edge. `weekly.yml` counts only new staff or service accounts (customer sign-ups are normal now) and
  delete requests waiting over 7 days.

## Outside scan: accepted warnings, with reason

- CSP, Permissions-Policy and Cross-Origin headers missing on Cloudflare's own 403 block page and its
  `cdn-cgi` style files: Cloudflare's pages, no content of ours.
- Customer page: "non-storable content" and "re-examine cache-control" (pages are sent `no-store` on
  purpose; static files may be cached 5 minutes), "modern web application" (information only), Cross-Origin-Embedder-Policy missing (not
  needed; it would block the Turnstile widget), "suspicious comments" in `app.js` (explanatory comments
  that contain words like "from" and "password"; nothing secret).

## Known gaps (none blocks 9 / 10)

- Two service-account passwords are 14 characters, below the key inventory's own rule (generated, 32+).
  Low risk (each gives one narrow role); rotate before the first app.
- Supabase can only require MFA for every organization member on the Pro plan. Today the only member
  (the owner) has MFA on; turn on the requirement if a second member is ever added on Pro.
- The design doc has no S6 row yet (the build plan names S1–S6); a suggestion adds it.

## Re-grade

Re-run this grade before the first real user of any app, and after any change to the Workers, the
database roles or the edge rules.
