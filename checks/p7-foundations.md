# Phase 7 exit tests: app foundations (rows S1–S11)

Graded live on the shell's test project, Dec 22–25, 2026. Each row's test is the one in the design doc's
9 / 10 checklist. Test accounts: the owner, a test staff member (left deactivated) and two test customers
(+test1, +test2). No real names, addresses or keys appear here.

**Result: S1–S11 PASS.** S9 and S10 pass with one accepted risk each (end of this file).

| Row | Test | Result | Evidence |
|---|---|---|---|
| S1 staff go beyond their role | An AI call on a table the role doesn't allow fails, and so does granting yourself a role | PASS | Dec 23: test staff with no role → `describe` lists nothing; read-only role → read ok, add refused. Admin kit: changing your own access refused. Database tests `07_staff_roles` (self-grant refused, admins only by the owner) |
| S2 removed staff keep access | A removed staff member's next AI call is refused | PASS | Dec 23: test staff deactivated → next call refused with a still-valid sign-in token; left deactivated |
| S3 staff actions not traceable | The log names who made each test call and change | PASS | Dec 23: AI call log and `audit.log` hold the staff id (never an email); a role change through the admin kit is logged with role `app_admin` and the owner's staff id |
| S4 background job fails silently | A job made to fail retries, then alerts | PASS | Dec 23 20:08 → 20:10: the test job retried with doubling waits, moved to `jobs-dlq`, and the alert email (job id, type, reason, no contents) arrived |
| S5 personal data in email logs | After a test email, logs hold no address or content | PASS | Dec 23: test emails in English and Spanish arrived (SPF, DKIM, DMARC pass); the live log showed only event, job, type and attempt. Resend keeps sent emails 30 days on its side (noted in the design doc) |
| S6 admin kit open to anyone | Without the staff sign-in, the admin kit can't be reached | PASS | Dec 23: no sign-in or a fake token → redirect to Cloudflare Access; workers.dev and preview addresses off. Dec 25: checked again (Access login required). Now also in the health check every 6 hours |
| S7 one customer reads another's data | A test customer asking for another customer's record gets nothing | PASS | Dec 24: as customer 2, SQL with that customer's token sees only their own profile. Database tests `10`, `11` (own rows only). On Dec 25 customer 2 no longer existed (deleted in the S10 test), so the owner accepted the Dec 24 proof plus the tests |
| S8 linked accounts reach too far | A guardian can't see an unlinked member, and an ended link stops access at once | PASS | Dec 25: as +test2, `my_members` → `[]` for +test1's members; adult link invite → accept → end, access gone at once; a mistyped invite address → "no account". Database test `11` (42 tests) |
| S9 weak or leaked customer passwords | A known leaked password is refused, and a burst of sign-in tries is blocked | PASS (accepted risk 1) | Dec 24: `password1234` refused by the Pwned Passwords check; 6 fast wrong sign-ins → 429. Dec 25: burst → 429, page shows "Demasiados intentos". A sign-up with a taken address gets the same answer as a new one, plus a private email to the owner (max 1 per hour) |
| S10 deleted or exported data goes astray | After deletion nothing of the test customer is readable except the archive's name and email, by an admin only; an export holds no one else's data | PASS (accepted risk 2) | Dec 25: download held only the customer's own and managed members' data. Delete → account locked and all sessions ended → admin restore within 3 days → delete after the window; SQL afterwards: 0 accounts, profiles, links, history and audit lines; 1 archive row (name and email, admin only) |
| S11 a customer session is stolen or outlives its use | The page's scripts see no session cookie; a signed-out session can't be reused; with 2-step on, the password alone doesn't sign in | PASS | Dec 24: `__Host-s` / `__Host-r` cookies HttpOnly, Secure, SameSite=Strict on the API only; access token 3600 s; refresh cookie renewed for 30 idle minutes; with 2-step on, password alone → "code needed". Dec 25: `document.cookie` is empty on the customer page |

## Accepted risks (owner decisions)

1. **S9: invite check says whether an address has an account.** When a signed-in customer invites an
   adult, a mistyped address gets "no account" instead of a fake "sent" (owner's choice, Dec 25, so typos
   are caught). This lets a signed-in customer test whether an address has an account. Limits: only
   signed-in customers, at most 10 "no account" answers per customer per day, then every invite is
   refused until the next day (UTC). Sign-up itself still gives the same answer either way.
2. **S10: name and email kept after deletion.** After a deletion the name and email stay in an
   admin-only archive, cleared automatically after 2 years (owner's choice, Dec 24), so staff can
   answer later questions about a closed account. Everything else is removed or anonymized.

## How each row is kept true

- Database rows (S1, S3, S7, S8, S10): pgTAP tests run on every pull request (`database-tests`, 165 tests).
- Worker rows (S4, S5, S9, S11): `worker-tests`, `jobs-tests`, `app-tests`, `admin-tests` on every pull request.
- S6 and the edge: `health.yml` every 6 hours (admin kit 302 to Access, account paths, HSTS).
- Staff, delete requests and accounts: `weekly.yml` every Monday (new staff or service accounts, delete
  requests waiting over 7 days).
