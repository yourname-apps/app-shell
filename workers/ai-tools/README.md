# AI tools server

Gives Claude six generic tools: describe, query, add, edit, undo, delete.

- Claude signs in with OAuth, limited to the owner's account.
- No tool can create code, workflows, keys or users, or move money.
- Writes need approval in Claude; scheduled tasks get read tools only.
- Every call is logged with its input and result, and calls are rate limited.

## Layout
- `src/`: the tools and the OAuth sign-in
- `test/`: tests, including a disallowed action that must fail

## Secrets
Listed here by name only, never their values. None yet.
