# app-shell

An empty, security-first template for new apps. It holds no app data, no app tables and no app names.
Every app made from it gets its own database, keys and domain.

Graded 9 / 10 on its own security checklist (`checks/grade-v1.2.md`).

## What runs

Five Cloudflare Workers, one Supabase project (database and sign-in), and four GitHub workflows.

| Part | Address | What it does |
|---|---|---|
| `workers/api` | `api.<domain>` | Public back end: forms, customer accounts, Supabase's email hook, one daily run, and payments when that module is on |
| `workers/app` | `app.<domain>` | Customer pages, English and Spanish: sign up, sign in, 2-step, my account, linked accounts, my data |
| `workers/admin` | `admin.<domain>` | Admin kit for owners and admins: people, roles, AI activity, delete requests |
| `workers/ai-tools` | `tools.<domain>` | Six tools for Claude (describe, query, add, edit, undo, delete), limited by each person's role |
| `workers/jobs` | none | Background jobs: emails, retries, alert when a job fails, one daily heartbeat |
| `supabase` | Supabase | Database migrations and their tests |

Customers go through the API Worker; staff sign in through Cloudflare Access. No browser and no Worker
connects to the database directly: they use the Data API with a token for one narrow role.

## What else is here

- `scripts`: the deploy command, its safety checks and a password helper
- `checks`: the proof for each row of the 9 / 10 checklist, and the grades
- `docs`: settings, edge rules, key inventory, incident plan (start with `docs/README.md`)
- `modules`: the optional parts, off by default: payments (built) and home server (not built yet)
- `.github/workflows`: CI, nightly backup, health check, weekly check
- `shared`, `web`: empty, kept for later (see their READMEs)

## Commands

| Command | What it does |
|---|---|
| `npm run setup` | In a copy of the template: names the app and fills in its settings (`docs/new-app.md`) |
| `npm run setup -- --check` | Shows which settings are ready and which are missing |
| `npm run deploy:dry` | Rehearses a deploy. Changes nothing, works from any branch |
| `npm run deploy` | Pushes database migrations, then deploys the five Workers |
| `npm run deploy -- --only=api` | One Worker only: `api`, `app`, `tools`, `admin` or `jobs` (still pushes migrations) |
| `npm run deploy -- --skip-db` | Workers only, no migrations |
| `npm run test:worker` (also `tools`, `admin`, `jobs`, `app`, `deploy`, `setup`) | Offline tests |
| `supabase test db --network-id local-network` | Database tests, on your laptop's database |

`npm run deploy` stops, before changing anything, unless you are signed in to this app's Cloudflare
account, the folder is linked to this app's Supabase project, and you are on the latest `main` with
every CI check green.

## Rules

- No secrets in this repo, ever. They live in a password manager and in Cloudflare, Supabase or GitHub secrets.
- Real values that aren't secret (domain, account ids) live in `shell.local.json`, which git ignores.
- `main` changes only through pull requests. A private repo on GitHub's free plan doesn't enforce this,
  so never merge a red pull request; the deploy command refuses a red `main`.
- A new path in a Worker needs the edge rule updated in the same pull request (`docs/edge-rules.md`).
- A new setting or key is added to `docs/settings.md` or `docs/key-inventory.md` in the same pull request.
- Every phase ends only when its exit tests pass **and these docs match what was built**.

## Report a security problem

See [SECURITY.md](SECURITY.md).
