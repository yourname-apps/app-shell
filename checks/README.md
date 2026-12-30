# Checks

The proof behind the 9 / 10 grade.

| File | What it is |
|---|---|
| `grade-v1.md`, `grade-v1.1.md`, `grade-v1.2.md` | The grade of each template version, row by row, with known gaps and accepted risks |
| `p4-ai-tools.md`, `p5-operations.md`, `p7-foundations.md`, `p8-payments.md` | Exit tests of phases 4, 5, 7 and 8, with evidence |
| `p3-cross-site.ps1` | Live test, row L3: requests from another site are refused |
| `p3-c5-burst.ps1` | Live test, row C5: a burst of 100 form posts saves nothing |
| `restore-drill-log.md` | Each restore drill, and how to restore a backup |

The two scripts read the domain from `shell.local.json`. The other tests run in CI: `supabase/tests`,
`workers/*/test` and `scripts/test`.
