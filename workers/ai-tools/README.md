# AI tools server

Gives Claude six generic tools: describe, query, add, edit, undo, delete.

- Claude signs in with OAuth; the person signs in through Cloudflare Access (GitHub, Google or an
  email code; owner and admin must use GitHub or Google, set in the Access policies). Only ACTIVE
  staff get a token (`api.ai_whoami`), and every tool call names the person (`p_staff`), so the
  database checks their roles each time: a deactivated person is refused at once.
  Only Claude's callback addresses may register as clients.
- Two addresses: `/mcp` (all six tools) and `/mcp-read` (describe and query only, for
  scheduled tasks). A token for one doesn't work on the other.
- No tool can run SQL, create or drop anything, or see keys. The database decides what the
  tools may touch: `app_private.ai_tables` lists the tables, readable view and writable columns.
- Writes need approval in Claude; every write returns an `undo_id`.
- Every call (and every refused sign-in) is written to `audit.ai_calls` with the staff id, never the
  email; calls are rate limited per person. Worker logs carry no data.

## Layout
- `src/index.js`: routing, sign-in (consent page, Access), the two MCP addresses
- `src/mcp.js`: the MCP protocol (stateless, JSON only)
- `src/tools.js`: the six tools and the database calls, with one-role tokens
- `src/access.js`, `src/pages.js`: Access sign-in (checks Access's signed ID token), consent page
- `test/`: offline tests, including the whole sign-in flow with the real OAuth library

## Settings
Vars (from `shell.local.json`, added by `scripts/deploy.mjs`): `PUBLIC_URL`, `ACCESS_OIDC_BASE`, `SUPABASE_URL`.
Key-value store: `OAUTH_KV` (its id comes from `shell.local.json`).

## Secrets
Names only, never values: `ACCESS_CLIENT_SECRET`, `SUPABASE_PUBLISHABLE_KEY`,
`READER_EMAIL`, `READER_PASSWORD`, `WRITER_EMAIL`, `WRITER_PASSWORD`.
