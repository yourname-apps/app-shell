# Edge rules (Cloudflare, per app)

Two kinds of firewall rules sit in front of the Workers. They live in the Cloudflare dashboard
(zone → **Security** → **Security rules**), not in this repo, so this page is their record.
Copy them when you set up a new app, and update them in the **same pull request** that adds a
path to a Worker: a path that is missing here is blocked at the edge with a 403 (the browser then
reports "could not connect").

Replace `<your domain>` with the app's domain.

## 1. API allow-list (custom rule, action **Block**)

Only these paths and methods reach the API Worker. Everything else gets Cloudflare's 403 before
any code runs.

| Method | Paths |
| --- | --- |
| GET | `/health`, `/auth/me`, `/auth/members`, `/auth/links` |
| POST, OPTIONS | `/forms/sample` |
| POST, OPTIONS | `/auth/signup`, `/auth/confirm`, `/auth/signin`, `/auth/mfa/verify`, `/auth/signout`, `/auth/me`, `/auth/password/forgot`, `/auth/password/reset`, `/auth/password/change`, `/auth/mfa/enroll`, `/auth/mfa/enroll/verify`, `/auth/mfa/disable` |
| POST, OPTIONS | `/auth/members/add`, `/auth/members/update`, `/auth/members/remove`, `/auth/links/invite`, `/auth/links/respond`, `/auth/links/end`, `/auth/export`, `/auth/delete` |
| POST | `/hooks/send-email` (Supabase's Send Email hook; signed) |

Expression (**Edit expression**):

```
(http.host eq "api.<your domain>" and not (
  (http.request.method eq "GET" and http.request.uri.path in {"/health" "/auth/me" "/auth/members" "/auth/links"})
  or (http.request.method in {"POST" "OPTIONS"} and http.request.uri.path in {"/forms/sample"
      "/auth/signup" "/auth/confirm" "/auth/signin" "/auth/mfa/verify" "/auth/signout" "/auth/me"
      "/auth/password/forgot" "/auth/password/reset" "/auth/password/change"
      "/auth/mfa/enroll" "/auth/mfa/enroll/verify" "/auth/mfa/disable"
      "/auth/members/add" "/auth/members/update" "/auth/members/remove"
      "/auth/links/invite" "/auth/links/respond" "/auth/links/end" "/auth/export" "/auth/delete"})
  or (http.request.method eq "POST" and http.request.uri.path eq "/hooks/send-email")
))
```

Check after saving (PowerShell). Our own Worker answers JSON; Cloudflare's block page is HTML:

```
# Reaches the Worker: {"error":"signed_out"} 401
curl.exe -s -w "`n%{http_code}`n" -H "Origin: https://app.<your domain>" https://api.<your domain>/auth/members
# Blocked at the edge: an HTML page and 403
curl.exe -s -w "`n%{http_code}`n" https://api.<your domain>/auth/nothing | Select-Object -Last 3
```

## 2. Forms burst limit (rate-limiting rule, the free plan's one)

URI path starts with `/forms/`, counted per IP, 10 requests per 10 seconds, action Block for 10 seconds.

## 3. Tools allow-list (custom rule, on tools.<your domain>)

GET/POST to the AI tools server's own paths only (see `workers/ai-tools/README.md`).

## 4. Kill switch (custom rule, normally **off**)

"Block all public functions": turned on only during an incident (see `docs/incident-plan.md`).

## History

- Phase 3: API allow-list with `/health` and `/forms/sample`.
- Phase 7 step 6: the customer account paths and the Send Email hook.
- Phase 7 step 7: members, links, download and delete.
