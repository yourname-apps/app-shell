# app-shell

An empty, security-first template for new apps. It holds no app data, no app tables and no app names.
Every app made from it gets its own database, keys and domain.

## What is inside
- `workers/api`: public back end (Cloudflare Workers)
- `workers/ai-tools`: AI tools server for Claude
- `web`: starter front end (Cloudflare Pages)
- `shared`: code used by more than one part
- `supabase`: database migrations and tests
- `modules`: optional parts, off by default
- `checks`: one test per row of the 9 / 10 security checklist
- `scripts`, `docs`, `.github/workflows`

## Rules
- No secrets in this repo, ever. Secrets live in a password manager and in Cloudflare, Supabase or GitHub secrets.
- `main` changes only through pull requests.
- Every phase ends only when its exit tests pass.

## Report a security problem
See [SECURITY.md](SECURITY.md).
