# Grade: template v1.0

Date: 2026-12-22. Graded on the shell's test project, live. Method: the 9 / 10 checklist in the design doc
("App Shell — Security-First Design"): the score is 9 / 10 only when every row passes its test.

**Result: 9 / 10.** Every core row passes. Payment rows (P1–P7) are graded in Phase 7 and home-server rows
(H1–H7) in Phase 8, when those optional modules exist; they are off, so they add nothing to attack today.

| Row | Test that proves it | Result | Evidence |
|---|---|---|---|
| C1 public endpoints as superuser | No app connection logs in as owner | PASS | Live sessions: apps only through `authenticator` (Data API, one-role tokens); no secret key in the repo (`git grep`) |
| C2 outdated software | Weekly check shows no version older than 30 days | PASS | `weekly.yml` row C2 = PASS; Renovate pins every version |
| C3 owner-level AI token | A disallowed action fails | PASS | Phase 4: drop table and reading the service-account table refused (`checks/p4-ai-tools.md`) |
| C4 personal data copied around | After a test submission, logs and alerts hold no personal data | PASS | Probe value found in no log or inbox; Worker logs not stored; every log line prints only id, method, path, status, code |
| C5 forms can be abused | A scripted burst of 100 is blocked | PASS | Phase 3: 90 × 429 + 10 × 403, 0 saved (`checks/p3-c5-burst.ps1`) |
| M1 unencrypted database link | A connection without SSL is refused | PASS | `sslmode=disable` → `ESSLREQUIRED` before any password check |
| M2 connector rules | Settings checked in each review | PASS | Reviewed 2026-12-22 |
| M3 link-shared files | An unsigned link is refused | PASS | No storage buckets at all (0 rows) |
| M4 health data readable by AI | An AI read returns masked values | N/A in the shell | The empty shell stores no health data; every app that does must pass M4 before launch |
| M5, M6 account grants | Review date logged | PASS | Google third-party access and recovery reviewed 2026-12-22 |
| M7 legacy workflows | The repo is the full inventory | PASS | Only the repo's 4 workflows and 2 Workers run; no Edge Functions, no scheduled database jobs |
| L1 unknown admins | Admin list matches the access list | PASS | GitHub, Cloudflare, Supabase: one admin, 2FA / passkey required (2026-12-22) |
| L2 long-lived tokens | An expired token is refused | PASS | Data API token refused after 1 hour (`PGRST303 JWT expired`); forged AI tools token → 401; refresh ≤ 14 days |
| L3 open CORS | A request from another site fails | PASS | Phase 3: 5 / 5 (`checks/p3-cross-site.ps1`) |
| No backups | Restore drill timed and logged | PASS | 35 minutes (`checks/restore-drill-log.md`) |
| Nobody notices an attack | A test alert reaches you | PASS | Phase 5 (`checks/p5-operations.md`) |
| Never checked from outside | Scan report with no High findings | PASS | OWASP ZAP baseline: High 0 on both hosts; SSL Labs A on all 8 addresses; DNSSEC active |
| R1 table without RLS | Fails the build | PASS | Phase 2 (PR #12 red, merge refused) |
| R2 secret in a commit | A test key is blocked | PASS | Phase 2 (gitleaks before commit) |
| R3 backups deleted | The backup token can't delete a file | PASS | Delete and overwrite refused (`ObjectLockedByBucketPolicy`) |
| R4 Supabase gone | Back within about 4 hours | PASS | Restore drill, 35 minutes |
| R5 raw tables from outside | A raw-table request is refused | PASS | Phase 2 (`PGRST106`) |

## Outside scan: what was fixed, what was accepted

Fixed (PR #35, re-checked live): HSTS (6 months, subdomains), Permissions-Policy and
Cross-Origin-Resource-Policy on both Workers; every AI tools response carries the full header set;
the consent page's style is allowed by its exact hash instead of `unsafe-inline`.

Accepted, with reason:
- CSP and Permissions-Policy missing on Cloudflare's own 403 block pages: Cloudflare's pages, no content of ours.
- `no-store` on API responses ("non-storable"): intended for an API.
- Cacheable `cdn-cgi/styles/cf.errors.css`: a Cloudflare static file.
- "Modern Web Application": informational only.

## Known gaps (none blocks 9 / 10)

- Two service-account passwords are 14 characters, below the key inventory's own rule (generated, 32+).
  Low risk (each gives one narrow role); rotate before the first app.
- Cloudflare's HSTS switch for Cloudflare-generated pages (the Workers already send HSTS themselves).

## Re-grade

Re-run this grade before the first real user of any app, and after any change to the Workers, the
database roles or the edge rules.
