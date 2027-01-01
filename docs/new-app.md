# Make a new app from the template

The order that works, because each part needs something from the one before. `settings.md` has the exact
value of every setting; the section numbers below point there.

`npm run setup` can be run as often as you like: press Enter to keep a value or to leave it for later.
`npm run setup -- --check` shows what is still missing.

1. **Accounts** (section 1). The company's own email, Supabase, Cloudflare and Resend accounts, and a GitHub
   organization. Use that company's browser profile from here on.
2. **Copy the template and name the app.**
   ```
   gh repo create YOUR-ORG/my-app --private --template yourname-apps/app-shell --clone
   cd my-app
   npm ci
   npm run setup
   ```
   Give it the names; press Enter for the settings you don't have yet. Then commit the names.
3. **GitHub settings** (section 2). A copy brings the files, not the settings: Actions permissions, Renovate
   and alerts are set again. Free private repos don't enforce the ruleset, so never merge a red pull request.
4. **Supabase project** (section 3), without the two hooks. Then `supabase link --project-ref <ref>` and
   `supabase db push --remote`. Now add the access token hook (its function exists after the push), the
   service accounts and the first owner.
5. **Domain, firewall and Turnstile** (section 4).
6. **Staff sign-in** (section 5) and **email** (section 6).
7. **Queues, key-value store and backup bucket** (section 7). Use the queue names shown there: they carry
   the app's name.
8. **`npm run setup` again**, for the settings you have now. Everything should say OK.
9. **First deploy** (section 10 has the wider login it needs): `npm run deploy:dry`, then `npm run deploy`.
10. **Worker secrets** (section 9). Then turn on Supabase's Send Email hook (section 3),
    and run `npm run door-key`: from then on the database answers only this app's own Workers.
    Set up the phone alarms (section 13), send a test alarm, and when a live drill has passed switch the guard
    on: `select app_private.guard_mode('act');`
11. **Backups and alerts**: the Actions secrets and variables (section 2). Run the backup and the health check
    by hand once, and do one restore drill (`../checks/restore-drill-log.md`).
12. **Claude connectors** (section 11), and payments if the app charges (section 12).
13. **Security check** before the first real user: go through `../checks/grade-v1.2.md` row by row for this
    app and record the results.

Then add the app's own tables, pages and privacy policy. The icons (`workers/app/public/favicon.svg`,
`workers/admin/public/favicon.svg`) are generic: replace them with the app's.
