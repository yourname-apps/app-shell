# Workflows

| File | When | What it does |
|---|---|---|
| `ci.yml` | Every pull request and every change to `main` | The 7 required checks |
| `backup.yml` | Every night, 10:17 UTC | Encrypted database backup to R2 |
| `health.yml` | Every 6 hours | Checks the live addresses from outside |
| `weekly.yml` | Mondays, 16:23 UTC | Security check; posts the result as an issue |

There is no deploy workflow: you deploy from your laptop, so no Cloudflare or database owner key is
stored in GitHub. Each file lists the secrets and variables it needs; `docs/settings.md` has them all.
Every action is pinned to an exact version. The default token is read-only (`weekly.yml` may also open issues).
