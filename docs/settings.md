# Settings

Every setting outside the code: where it is and what it must be. This is the record of phases 1 to 8,
in the order a new app needs them. Dashboards move things around, so a name may differ slightly.

Replace `<domain>` with the app's domain and `<ref>` with its Supabase project ref. **Keys:** this page
says which to create; `key-inventory.md` says where each one lives and when to rotate it.

## 1. Accounts (phase 1)

Each company has its own email, Supabase, Cloudflare and Resend accounts. GitHub is one login for the
person who runs them, with one free organization per company (GitHub allows one free account per person).

| Where | Setting |
|---|---|
| Every account | A passkey on two devices, or where passkeys aren't offered an authenticator app; recovery codes in the password manager; one admin only |
| Password manager | Two passkeys; vault locks after 15 minutes; master password and its own recovery code on paper, not in the vault |
| GitHub organization | Require two-factor authentication; base permissions: **No permission** |
| Supabase | Use only the company's own login as owner or admin: the two free projects are counted against every owner and admin |
| Browser | One browser profile per company, so two companies are never signed in side by side |
| Password manager note "Access list" | One line per account: how you sign in, the backup method, where the recovery codes are. Reviewed every 3 months |

## 2. GitHub repository (phase 2)

| Where | Setting |
|---|---|
| Settings → Actions → General | Workflow permissions: **Read repository contents only**; Actions may not create or approve pull requests |
| Settings → Rules → ruleset `protect-main` | On the default branch: no deletion, no force push, pull request required (0 approvals), the 7 CI checks required (from GitHub Actions only), nobody can bypass |
| Settings → Advanced Security | Secret protection, push protection, Dependabot alerts, private vulnerability reporting (free on public repos) |
| Renovate app | "Renovate Only", this repository only (settings in `renovate.json`) |
| Your notifications → Actions | Email, only for failed workflows; watch the repository, so the weekly issue reaches you |

The 7 required checks: `secret-scan`, `database-tests`, `worker-tests`, `tools-tests`, `admin-tests`,
`jobs-tests`, `app-tests`.

**Private repos on the free plan:** GitHub doesn't enforce rulesets there. The checks still run, and
`npm run deploy` refuses anything that isn't a green `main`.

Commit hook, once per clone: `git config core.hooksPath .githooks`. It runs gitleaks and blocks your domain.

### Actions secrets and variables (phase 5)

| Name | Kind | Value |
|---|---|---|
| `BACKUP_DATABASE_URL` | Secret | `postgresql://backup_reader.<ref>@<session pooler host>:5432/postgres?sslmode=require` with **no password in it** |
| `BACKUP_DATABASE_PASSWORD` | Secret | `backup_reader`'s password: letters and numbers only |
| `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `R2_ENDPOINT` | Secrets | The bucket-scoped R2 token |
| `R2_BUCKET` | Variable | The backup bucket's name |
| `BACKUP_AGE_RECIPIENT` | Variable | The **public** backup key (`age1…`) |
| `BACKUP_PG_MAJOR` | Variable | The database's major version, for example `17` |
| `SHELL_DOMAIN` | Variable | `<domain>`; without it the health check skips itself |

## 3. Supabase project (phases 2, 5 and 7)

| Where | Setting |
|---|---|
| New project | Not connected to GitHub; Data API on; **automatic access to new tables off**; automatic RLS on; plain Postgres; database password of 32 letters and numbers |
| Settings → API Keys | Legacy JWT-based keys (`anon`, `service_role`) disabled |
| Database → Settings → SSL | **Enforce SSL** on |
| Integrations → Data API | Exposed schemas: only `api`; extra search path: only `extensions` |
| Authentication → Hooks | Custom access token: the Postgres function `app_private.custom_access_token_hook` (gives each service account its one role) |
| Authentication → Hooks | Send Email: HTTPS, `https://api.<domain>/hooks/send-email`, with a generated secret |
| Authentication → URL Configuration | Site URL `https://app.<domain>`; one redirect URL, exactly `https://app.<domain>/auth/confirm`, no wildcard |
| Authentication → Email | Confirm email on; secure email change on; minimum password length 12; no required character types |
| Authentication → Multi-Factor | Authenticator app on; phone off |
| Authentication → SMTP | Host `smtp.resend.com`, port `465`, user `resend`, sender `no-reply@mail.<domain>` |
| Authentication → Rate limits | 30 emails an hour |
| Access tokens | 3600 seconds (the default) |

Don't use `supabase config push`: it would copy the laptop's settings to the live project.

### Service accounts

Authentication → Users → **Create new user**, auto-confirm on, a generated password of 32 or more letters
and numbers. Then give each one its role in the SQL Editor (one row each):

```sql
insert into app_private.service_accounts (user_id, db_role, purpose)
select id, 'app_public', 'API Worker' from auth.users where email = 'api-worker@example.com';
```

| Account | Role | Used by |
|---|---|---|
| `api-worker@example.com` | `app_public` | API Worker |
| `ai-reader@example.com` | `app_read` | AI tools, reading |
| `ai-writer@example.com` | `app_write` | AI tools, writing |
| `admin-kit@example.com` | `app_admin` | Admin kit |
| `watch@example.com` | `app_watch` | Jobs Worker, reading the guard's alarms |

`backup_reader` is a database role, not an Auth user. Set its password as a hash with
`scripts/role-password-hash.mjs` (how to is at the top of that file).

First owner, once per project: `select app_private.bootstrap_owner('<your email>', '<your name>');`

## 4. Domain and firewall in Cloudflare (phase 3)

| Where | Setting |
|---|---|
| Domain registration | Registrar lock, auto-renew and DNSSEC on |
| SSL/TLS → Overview | **Full (strict)** |
| SSL/TLS → Edge Certificates | Always Use HTTPS on; minimum TLS 1.2; TLS 1.3 on; Automatic HTTPS Rewrites on |
| SSL/TLS → Edge Certificates → HSTS | 6 months, subdomains on, preload off, no-sniff on |
| Security → Settings | Bot Fight Mode off (it can block the test scripts); the free managed rules are always on |
| Security → Security rules | The four rules in `edge-rules.md` |
| DNS | Nothing to add for `api`, `app`, `tools` and `admin`: the deploy creates those records |
| Alerts | HTTP DDoS attack, Universal SSL, Security Insights (all classes): by email |

**Turnstile** (bot check): one widget, hostnames `<domain>` and `app.<domain>`, mode Managed, pre-clearance
off. The site key goes in `shell.local.json`; the secret key is a Worker secret.

## 5. Staff sign-in: Cloudflare Zero Trust (phase 7)

Plan: Zero Trust Free. It asks for a card; people beyond 50 are blocked, not billed.

| Where | Setting |
|---|---|
| Identity providers | One-time PIN, GitHub, Google |
| Rule groups | `staff-admins` (owners and admins) and `staff` (everyone else), kept by hand |
| Policy "Owners and admins (GitHub)" | Allow; include `staff-admins`; require login method GitHub |
| Policy "Owners and admins (Google)" | Allow; include `staff-admins`; require login method Google |
| Policy "Staff" | Allow; include `staff` |
| App "AI tools" | SaaS, **OIDC**; scopes `openid` and `email`; redirect `https://tools.<domain>/callback`; PKCE on; refresh tokens off; all three policies; GitHub, Google and One-time PIN; App Launcher off |
| App "Admin kit" | Self-hosted, `admin.<domain>`; session 8 hours; only the two "Owners and admins" policies; GitHub and Google only |

One policy per login method, on purpose: two methods under one "Require" means **both**, which locks everyone out.

The AI tools app gives `accessOidcBase` and a client secret; the admin kit app gives `adminAccessAud`.

## 6. Email: Resend (phase 7)

| Where | Setting |
|---|---|
| Account | Two-factor on |
| Domain | `mail.<domain>` (a subdomain, so the main domain's reputation is separate); click and open tracking **off**; add the DNS records it shows, not proxied |
| API keys | Two, both "Sending access" for this domain only: `jobs-worker` and `supabase-auth-smtp` |
| Cloudflare DNS, TXT `_dmarc` | `v=DMARC1; p=reject; sp=quarantine; adkim=r; aspf=r` |
| Cloudflare DNS, TXT `@` | `v=spf1 -all` |

The last two say "the main domain never sends email". **If the company already sends email from
`<domain>`, don't add them**: its mail would be rejected. Look for existing SPF and DMARC records first.

## 7. Queues, storage and backups in Cloudflare (phases 4, 5 and 7)

| What | Setting |
|---|---|
| Queues | `jobs` and `jobs-dlq` |
| Key-value store | `ai-tools-oauth`; its id goes in `shell.local.json` as `toolsKvId` |
| R2 bucket for backups | Standard storage; **bucket lock** on all objects for 90 days; delete objects after 100 days |
| R2 token | Object Read & Write, that one bucket only |
| Usage alert | R2 storage at 5 GB (the first 10 GB are free; a card is on file) |
| Backup key | `age-keygen` on your laptop: the private key goes only in the password manager, then delete the file |

## 8. `shell.local.json`

`npm run setup` asks for these and saves them. Git ignores the file. None of these are secrets.

| Name | Value |
|---|---|
| `domain` | The app's domain, without `www` or `https://` |
| `cloudflareAccountId` | From `npx wrangler whoami`, signed in as this company. Deploys go only to this account |
| `allowedOrigins` | Sites that may post the public form, for example `["https://<domain>"]` |
| `supabaseUrl` | `https://<ref>.supabase.co`. Migrations go only to this project |
| `accessOidcBase` | `https://<team>.cloudflareaccess.com/cdn-cgi/access/sso/oidc/<client id>` |
| `toolsKvId` | The key-value store's id |
| `adminAccessAud` | The admin kit app's AUD tag |
| `mailFrom` | `no-reply@mail.<domain>` |
| `turnstileSiteKey` | The Turnstile site key |
| `supportEmail` | An address you read; customers see it |
| `payments` | `{ "enabled": false, "live": false }` unless the app takes payments (section 12) |

Then link the database: `supabase link --project-ref <ref>`.

## 9. Worker secrets

Set each one with `npx wrangler secret put <NAME> --name <worker>` and paste it at the hidden prompt.
Check the names with `npx wrangler secret list --name <worker>`; values are never shown.

`secret put` does **not** go through the deploy's safety checks. Run `npx wrangler whoami` first and check
it shows this company's account.

| Worker | Secrets |
|---|---|
| `api-worker` | `SUPABASE_PUBLISHABLE_KEY`, `SERVICE_EMAIL`, `SERVICE_PASSWORD`, `TURNSTILE_SECRET`, `SEND_EMAIL_HOOK_SECRET`, `DOOR_KEY` |
| `ai-tools-worker` | `SUPABASE_PUBLISHABLE_KEY`, `READER_EMAIL`, `READER_PASSWORD`, `WRITER_EMAIL`, `WRITER_PASSWORD`, `ACCESS_CLIENT_SECRET`, `DOOR_KEY` |
| `admin-worker` | `SUPABASE_PUBLISHABLE_KEY`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `DOOR_KEY` |
| `jobs-worker` | `RESEND_API_KEY`, `ALERT_EMAIL`, `SUPABASE_PUBLISHABLE_KEY`, `WATCH_EMAIL`, `WATCH_PASSWORD`, `HC_PING_KEY`, `DOOR_KEY` |
| `app-worker` | None |

`DOOR_KEY` is the exception: never type it. `npm run door-key` makes it, gives it to the four Workers and
prints the one SQL line that turns the door on. It is never shown, and you keep no copy: if in doubt,
`npm run door-key -- --rotate` replaces it with no downtime.

With payments on, `api-worker` also needs `STRIPE_KEY` and `STRIPE_WEBHOOK_SECRET` (section 12).

`workers.dev`, preview addresses and stored logs stay **off** for every Worker.

## 10. Wrangler login

Narrow, and only while you deploy. A plain `wrangler login` asks for far more than this needs.

```
npx wrangler login --use-keyring --scopes account:read user:read workers:write workers_scripts:write queues:write
```

- First deploy of an address, add: `workers_routes:write zone:read`
- To create the key-value store, add: `workers_kv:write`
- To watch live logs with `wrangler tail`, add: `workers_tail:read`

When you finish: `npx wrangler logout`.

## 11. Claude connectors (phase 4)

| Connector | Address | Permissions |
|---|---|---|
| Full | `https://tools.<domain>/mcp` | `describe` and `query` allowed; `add`, `edit`, `delete` and `undo` **always ask** |
| Read only | `https://tools.<domain>/mcp-read` | For scheduled tasks: it has only `describe` and `query` |

## 12. Payments: only for apps that charge (phase 8)

Off by default. With it off, the API Worker holds no payment code and these paths stay blocked. Each
company needs its own Stripe account.

| Where | Setting |
|---|---|
| Stripe account | A passkey and a second 2-step method; only the owner in the team; emails on for disputes, payouts and bank or team changes |
| Stripe sandbox | Do all testing there. A sandbox doesn't need the account to be activated |
| Stripe → Product catalog | The products and prices; copy each `price_…` id into the admin kit's Payments tab |
| Stripe → Customer portal | Allow: payment method, invoice history, cancel at the end of the period. Don't allow: switching plans or quantities |
| Stripe → API keys | A **restricted** key with only Checkout Sessions: Write and Customer portal: Write. Stripe may pre-select more: remove them |
| Stripe → Webhooks | `https://api.<domain>/hooks/stripe`, with the 9 events listed in `workers/api/README.md` |
| Worker secrets, `api-worker` | `STRIPE_KEY` (`rk_…`) and `STRIPE_WEBHOOK_SECRET` (`whsec_…`) |
| Database, SQL Editor, once | `select app_private.module_set('payments', true);` |
| Cloudflare firewall | The API allow-list with payments (`edge-rules.md`, section 1b) |
| `shell.local.json` | `"payments": { "enabled": true, "live": false }`, then deploy `api`, `app` and `admin` |

`"live": true` is only for a real app's production, after every go-live check in `checks/p8-payments.md`.

## 13. Phone alarms: Healthchecks.io (phase 10)

Free plan: 20 checks per account; each app uses 4. One project per app, with a passkey on the account.

| Check (name = what your phone shows) | Slug | Period | Grace |
|---|---|---|---|
| `<app>: guard is silent` | `guard` | 5 minutes | 30 minutes |
| `<app>: RED ALARM` | `alarm-red` | 365 days | 1 day |
| `<app>: orange alarm` | `alarm-orange` | 365 days | 1 day |
| `<app>: backup missing` | `backup` | 1 day | 3 hours |

Project Settings → **ping key** → create: it is the secret `HC_PING_KEY` of the jobs Worker and of GitHub Actions.
Integrations → the phone app (ntfy: a long random topic name, because whoever knows it can read it; highest
priority for "down") and email. In the phone's settings, let that app ring through Do Not Disturb.
Try it: `select app_private.guard_test('red');` in the SQL Editor.

## 14. Laptop (phase 2)

- Tools: Git, Node.js, GitHub CLI, gitleaks, Supabase CLI (the version in `ci.yml`), Docker Desktop, `age`.
- Usage statistics off: `supabase telemetry disable` and `npx wrangler telemetry disable`.
- Local database reachable only from the laptop:
  `docker network create -o 'com.docker.network.bridge.host_binding_ipv4=127.0.0.1' local-network`, then
  add `--network-id local-network` to every `supabase` command that starts containers.
- Windows firewall: block incoming TCP ports 54320–54329.
- Two apps can't run their local databases at the same time: they use the same ports.

## Limits of the free plans

Checked December 26, 2026. They change, so check again before relying on one.

| Service | Limit | When you reach it |
|---|---|---|
| Supabase | 2 active projects per person, 500 MB each; pauses after a week of low activity | Warning, then restrictions. No charge without a paid plan |
| Cloudflare Workers | 100,000 requests a day and 5 scheduled runs per account (an app uses 2) | Visitors get an error until midnight UTC |
| Resend | 100 emails a day, 3,000 a month | Emails stop |
| GitHub Actions, private repos | $12 of use a month, about 2,000 minutes | Checks stop, and so do deploys, until the next month |
