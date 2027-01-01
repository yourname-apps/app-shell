# Key inventory

Every key, password and token the shell uses: its name, where the value lives, what it can do and when to
rotate it. **Never put values here.** Values live only in the password manager or in the service's own
secret store. Keep the "Last rotated" dates in the password manager item (custom field "Last rotated"),
so this file never needs real values or dates for a specific app.

Naming in the password manager: `<project> · <what>` (for example `<project> · backup_reader`).

| Key | Lives in | Can do | Used by | Rotate |
|---|---|---|---|---|
| Database owner password (`postgres`) | Password manager | Everything in the database | You, for migrations only | Yearly, and after any incident |
| `backup_reader` password | Password manager; GitHub secret `BACKUP_DATABASE_PASSWORD` | Read all data, nothing else | Nightly backup, weekly check | Yearly; letters and numbers only |
| Service account `api-worker` (role app_public) | Password manager; Worker secrets of the API Worker | Call the public form functions only | API Worker | Yearly |
| Service accounts `ai-reader` / `ai-writer` (app_read / app_write) | Password manager; Worker secrets of the AI tools Worker | Read views / audited writes to listed tables | AI tools Worker | Yearly |
| Service account `admin-kit` (role app_admin) | Password manager; Worker secrets `ADMIN_EMAIL`, `ADMIN_PASSWORD` of the admin kit Worker | Run the `api.admin_*` functions only (each checks the person is an active owner or admin) | Admin kit Worker | Yearly |
| Service account `watch` (role app_watch) | Password manager; Worker secrets `WATCH_EMAIL`, `WATCH_PASSWORD` of the jobs Worker | Read alarm codes and mark them as sent; nothing else | Jobs Worker | Yearly |
| Healthchecks.io ping key `HC_PING_KEY` | Password manager; Worker secret of the jobs Worker; GitHub secret `HC_PING_KEY` | Ring or quiet the phone alarms of this app; can't read or change settings | Jobs Worker, nightly backup | Yearly, or at once if leaked |
| Supabase publishable key | Worker secrets | Nothing on its own (RLS and roles decide) | The Workers that use the database | When Supabase rotates keys |
| Door key `DOOR_KEY` | Worker secret of the API, AI tools, admin kit and jobs Workers only; no copy anywhere. The database keeps its sha256 | Nothing alone: the database refuses every request that doesn't show it | Those four Workers | Yearly, and after any incident: `npm run door-key -- --rotate` |
| Supabase JWT signing key (ECC) | Supabase (never exported) | Signs every login token | Supabase Auth | Only after an incident (rotate in Supabase) |
| Access for SaaS client secret (AI tools app) | Password manager; Worker secret `ACCESS_CLIENT_SECRET` of the AI tools Worker | Lets the AI tools read who signed in through Access | AI tools Worker | Yearly |
| GitHub and Google OAuth clients for Cloudflare Access (login methods) | Password manager; Cloudflare Zero Trust → Identity providers | Let Access sign people in with GitHub or Google | Cloudflare Access | Yearly |
| Resend API key `jobs-worker` (sending only, one domain) | Password manager; Worker secret `RESEND_API_KEY` of the jobs Worker | Send email from mail.<domain> only; can't read emails or change settings | Jobs Worker | Yearly, or at once if leaked |
| Resend API key `supabase-auth-smtp` (sending only, one domain) | Password manager; Supabase → Authentication → SMTP password | Send Supabase sign-in emails from mail.<domain> only | Supabase Auth | Yearly, or at once if leaked |
| Alert address `ALERT_EMAIL` | Worker secret of the jobs Worker | Where dead-job alerts go (not a credential; kept out of the code) | Jobs Worker | When the owner changes |
| Supabase Send Email hook secret (`v1,whsec_…`) | Password manager; Worker secret `SEND_EMAIL_HOOK_SECRET` of the API Worker; Supabase → Auth Hooks | Lets the API Worker prove an email request really came from Supabase | API Worker | When the hook is recreated, or at once if leaked |
| Turnstile site key | `shell.local.json` (git-ignored), deployed as the var `TURNSTILE_SITE_KEY` of the App Worker | Not secret: shown to browsers for the bot check | App Worker | Only if the widget is recreated |
| Admin kit Access AUD tag | `shell.local.json` (git-ignored), deployed as the var `ACCESS_AUD` | Not secret: names which Access app the admin kit trusts | Admin kit Worker | Only if the Access app is recreated |
| AI tools Worker secrets (all) | Cloudflare (`npx wrangler secret list --name <worker>`) | See the rows above | AI tools Worker | With the key each one holds |
| Stripe restricted key `STRIPE_KEY` (`rk_…`), only with payments on | Password manager; Worker secret of the API Worker | Create Checkout and Customer Portal sessions; can't refund or list customers | API Worker | Yearly, or at once if leaked |
| Stripe webhook signing secret `STRIPE_WEBHOOK_SECRET` (`whsec_…`), only with payments on | Password manager; Worker secret of the API Worker | Lets the API Worker prove an event really came from Stripe | API Worker | Yearly, or at once if leaked |
| Turnstile secret | Cloudflare Turnstile; Worker secret `TURNSTILE_SECRET` | Verify form challenges | API Worker | Yearly |
| R2 token (bucket-scoped, Object Read & Write) | Password manager; GitHub secrets `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` | Add and read files in the backup bucket; can't delete or overwrite (bucket lock) | Nightly backup, weekly check | Yearly |
| Backup encryption key, private (`AGE-SECRET-KEY-…`) | Password manager only | Opens every backup | You, for restores | Only if it may have leaked: new key pair, then keep the old private key until its backups expire |
| Backup encryption key, public (`age1…`) | GitHub variable `BACKUP_AGE_RECIPIENT` | Locks backups (not secret) | Nightly backup | With the private key |
| Wrangler login | OS keyring, narrow scopes; log out after deploys | Deploy Workers | You | Each session (`npx wrangler logout`) |
| GitHub, Cloudflare, Supabase, password manager accounts | Passkeys or hardware keys | Admin of everything | You | Review the access list quarterly |

## After an incident

Rotate in this order: the key that leaked → anything it could read or reach → the database owner password →
service accounts → R2 token → OAuth client secret. After each rotation: redeploy or update the secret,
run the health check (`gh workflow run health.yml`) and, for backup keys, the nightly backup by hand.
