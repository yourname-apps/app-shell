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

### 1b. Only for apps with the payments module on (Phase 8)

Five more paths, and only when `shell.local.json` has `"payments": { "enabled": true }`: an app
without payments keeps the expression above, so these paths stay blocked at the edge.

| Method | Paths |
| --- | --- |
| GET | `/auth/pay/prices`, `/auth/pay/mine` |
| POST, OPTIONS | `/auth/pay/checkout`, `/auth/pay/portal` |
| POST | `/hooks/stripe` (Stripe's events; signed) |

Expression with payments:

```
(http.host eq "api.<your domain>" and not (
  (http.request.method eq "GET" and http.request.uri.path in {"/health" "/auth/me" "/auth/members" "/auth/links"
      "/auth/pay/prices" "/auth/pay/mine"})
  or (http.request.method in {"POST" "OPTIONS"} and http.request.uri.path in {"/forms/sample"
      "/auth/signup" "/auth/confirm" "/auth/signin" "/auth/mfa/verify" "/auth/signout" "/auth/me"
      "/auth/password/forgot" "/auth/password/reset" "/auth/password/change"
      "/auth/mfa/enroll" "/auth/mfa/enroll/verify" "/auth/mfa/disable"
      "/auth/members/add" "/auth/members/update" "/auth/members/remove"
      "/auth/links/invite" "/auth/links/respond" "/auth/links/end" "/auth/export" "/auth/delete"
      "/auth/pay/checkout" "/auth/pay/portal"})
  or (http.request.method eq "POST" and http.request.uri.path in {"/hooks/send-email" "/hooks/stripe"})
))
```

Check after saving: `/hooks/stripe` without a signature answers the Worker's JSON
`{"error":"bad_signature"}` and 400; `/auth/pay/prices` with the app's Origin answers `signed_out` and 401.

## 2. Forms burst limit (rate-limiting rule, the free plan's one)

URI path starts with `/forms/`, counted per IP, 10 requests per 10 seconds, action Block for 10 seconds.

## 3. Tools allow-list (custom rule, action **Block**)

Only the 10 addresses the sign-in and the tools need reach the AI tools server.

```
(http.host eq "tools.<your domain>" and not (
  http.request.method in {"GET" "POST"} and http.request.uri.path in {"/mcp" "/mcp-read" "/authorize" "/callback"
    "/oauth/token" "/oauth/register" "/.well-known/oauth-authorization-server" "/.well-known/oauth-protected-resource"
    "/.well-known/oauth-protected-resource/mcp" "/.well-known/oauth-protected-resource/mcp-read"}
))
```

## 4. Kill switch (custom rule, action **Block**, placed first, normally **off**)

Name: "Kill switch: block all public functions". Turned on only during an incident (see `docs/incident-plan.md`).

```
(http.host in {"api.<your domain>" "tools.<your domain>"})
```

The customer pages at `app.` still open, but nothing in them works. The admin kit stays reachable for staff.

## 5. HSTS for the whole domain (SSL/TLS setting, not a rule)

The Workers send their own HSTS header, but pages that Cloudflare makes itself (the block page
above, the Access sign-in redirect in front of the admin kit) only get one from this switch.
Without it SSL Labs grades `admin.` A instead of A+ and the outside scan warns on every 403.

Zone → **SSL/TLS** → **Edge Certificates** → **HTTP Strict Transport Security (HSTS)** → **Enable HSTS**:

- **Enable HSTS** → On
- **Max Age** → 6 months (SSL Labs needs 6 months or more for A+)
- **Apply HSTS policy to subdomains** → On (every subdomain must serve HTTPS only; email-only
  subdomains such as `mail.` have no website and are not affected)
- **Preload** → Off (the browsers' built-in list is hard to leave; decide per app, later)
- **No-Sniff header** → On

Browsers that visit remember this for the max age, so turning it off later does not take effect
at once. The health check (`health.yml`) fails if the header goes missing.

Check after saving (PowerShell): both lines must show `max-age=15552000; includeSubDomains`.

```
curl.exe -sI https://admin.<your domain>/ | Select-String -Pattern strict-transport
curl.exe -sI https://api.<your domain>/not-a-real-path | Select-String -Pattern strict-transport
```

## History

- Phase 3: API allow-list with `/health` and `/forms/sample`.
- Phase 7 step 6: the customer account paths and the Send Email hook.
- Phase 7 step 7: members, links, download and delete.
- Phase 7 step 8: HSTS for the whole domain (section 5).
- Phase 8 step 6: the payment paths (section 1b), for apps with payments on.
