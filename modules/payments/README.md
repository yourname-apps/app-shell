# Payments module (optional, off by default)

Stripe hosted Checkout and Customer Portal. Card numbers never reach the shell.
Access unlocks only from a verified Stripe event. Checklist rows P1 to P7 (`checks/p8-payments.md`).

There is no code in this folder. When the module is off, the API Worker is built without any payment code.

- Code: `workers/api/src/payments.js`, plus the payment parts of `workers/app` and `workers/admin`
- Database: the `payments` migrations in `supabase/migrations`
- How to turn it on: `docs/settings.md`, section 12
- How it works: `workers/api/README.md`, "Payments"
- Before an app takes real money: the go-live checks in `checks/p8-payments.md`
