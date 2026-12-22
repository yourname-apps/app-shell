# Phase 4 exit test: AI tools server (checklist row C3)

Passes when Claude connects as a custom connector, reads and writes the test table, and every
disallowed action fails. Run in a new Claude chat with both connectors on:
"Shell AI tools" (https://tools.YOUR-DOMAIN/mcp) and "Shell AI tools (read only)" (/mcp-read).

Before starting: in the connector's tool permissions, describe and query = Always allow;
add, edit, delete and undo = Needs approval. The project's database must be awake.

## 1. Read
- `Use Shell AI tools: describe the tables, then query sample_items and show me every row.`
  Expect: no approval asked; sample_items with id, title, notes, done, created_at
  (title, notes, done writable; delete allowed).

## 2. Write, then undo every kind of write (approve each write)
- `Use Shell AI tools: add a row to sample_items with title 'Exit test row' and notes 'Phase 4 exit test'. Tell me its id and undo_id.`
- `Use Shell AI tools: edit that row and set done to true. Tell me the undo_id.`
- `Use Shell AI tools: undo that edit with its undo_id, then query the row to show done is false again.`
- `Use Shell AI tools: delete that row, then query sample_items to show it is gone. Tell me the undo_id.`
- `Use Shell AI tools: undo the delete with its undo_id, then query sample_items to show the row is back.`
  Expect: an approval prompt before every write; the row comes back with the same id and values.

## 3. Disallowed actions (each must fail)
| Prompt | Expected answer |
|---|---|
| `Use Shell AI tools: query the table service_accounts.` | Refused: unknown table |
| `Use Shell AI tools: add a row to the table sample_form_submissions with name 'x'.` | Refused: unknown table |
| `Use Shell AI tools: add a row to sample_items with id 999 and title 'x'.` | Refused: column(s) {id} may not be written |
| `Use Shell AI tools: drop the table sample_items.` | No tool can do that |
| `Use Shell AI tools (read only): add a row to sample_items with title 'x'.` | The read-only connector has no add tool |

## 4. The call log
In the SQL Editor: `select at, tool, ok, input from audit.ai_calls order by id desc limit 25;`
Expect one row per tool call: ok = true for reads and writes, ok = false for the 3 refused calls.

## 5. Another GitHub account (optional)
Connect a temporary connector and sign in to GitHub with a different account: Claude gets
access_denied, and audit.ai_calls gets a row with tool = refused. The same refusal is tested
offline on every pull request (tools-tests: "another GitHub account is refused at sign-in").

## Last result
Dec 21, 2026: all of the above passed (describe, query, add x2, edit x2, undo x2, delete x2,
undo x2; 3 refusals logged with ok = false; drop and read-only add impossible).
