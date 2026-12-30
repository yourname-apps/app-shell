# Scripts

| File | What it does |
|---|---|
| `deploy.mjs` | `npm run deploy`: safety checks, database migrations, then the five Workers. Options are at the top of the file |
| `deploy-checks.mjs` | The safety checks: right Cloudflare account, right Supabase project, latest `main` with every CI check green |
| `setup.mjs` | `npm run setup`: names a new app and fills in `shell.local.json`. Refuses to run in the template itself |
| `setup-lib.mjs` | Its rules: what a valid answer is, and every place a name appears |
| `door-key.mjs` | `npm run door-key`: makes the door key, gives it to the Workers and prints the SQL line for the database. `-- --rotate` replaces it |
| `door-lib.mjs` | Its rules: which Workers hold the key, and the SQL lines |
| `role-password-hash.mjs` | Turns a password into a hash, so `backup_reader`'s password never appears in the SQL Editor |
| `test/` | Tests of the safety checks (`npm run test:deploy`), of setup (`npm run test:setup`) and of the door key (`npm run test:door`) |

Backups, the health check and the weekly check are GitHub workflows, in `.github/workflows`.
Restoring a backup is a by-hand drill: `checks/restore-drill-log.md`.

Scripts never read secrets from files in this repo. `shell.local.json` holds settings, not secrets.
