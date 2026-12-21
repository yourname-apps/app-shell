# AI tools server

Gives Claude six generic tools: describe, query, add, edit, undo, delete.

- Claude signs in with OAuth; the person signs in with GitHub, and only one GitHub account
  (by its numeric id) is let in. Only Claude's callback addresses may register as clients.
- Two addresses: `/mcp` (all six tools) and `/mcp-read` (describe and query only, for
  scheduled tasks). A token for one doesn't work on the other.
- No tool can run SQL, create or drop anything, or see keys. The database decides what the
  tools may touch: `app_private.ai_tables` lists the tables, readable view and writable columns.
- Writes need approval in Claude; every write returns an `undo_id`.
- Every call (and every refused sign-in) is written to `audit.ai_calls`; calls are rate limited
  per person. Worker logs carry no data.

## Layout
- `src/index.js`: routing, sign-in (consent page, GitHub), the two MCP addresses
- `src/mcp.js`: the MCP protocol (stateless, JSON only)
- `src/tools.js`: the six tools and the database calls, with one-role tokens
- `src/github.js`, `src/pages.js`: GitHub sign-in helpers, consent page
- `test/`: offline tests, including the whole sign-in flow with the real OAuth library

## Settings
Vars (from `shell.local.json`, added by `scripts/deploy.mjs`): `PUBLIC_URL`, `ALLOWED_GITHUB_ID`, `SUPABASE_URL`.
Key-value store: `OAUTH_KV` (its id comes from `shell.local.json`).

## Secrets
Names only, never values: `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `SUPABASE_PUBLISHABLE_KEY`,
`READER_EMAIL`, `READER_PASSWORD`, `WRITER_EMAIL`, `WRITER_PASSWORD`.
