# Phase 8 exit tests: payments module (rows P1–P7)

Graded live on the shell's test project with the payments module turned on and a Stripe **sandbox**
(never activated, no real money), Dec 28–29, 2026. Each row's test is the one in the design doc's 9 / 10
checklist. Test accounts: the owner and one test customer. No real names, addresses or keys appear here.

**Result: P1–P7 PASS.** Two items can only be confirmed once an app's Stripe account is live (end of
this file). With the module off, the API Worker carries no payment code (last section).

| Row | Test | Result | Evidence |
|---|---|---|---|
| P1 card data on our servers | No card fields in the app; Stripe's PCI form shows SAQ A | PASS | Dec 29: Buy and Subscribe open `checkout.stripe.com` (sandbox banner); cancel and cards go through `billing.stripe.com`. Our pages have no card fields; the Worker accepts only a price key from the browser. Stripe's own PCI Attestation of Compliance (Mar 2026 – Mar 2027) is in the dashboard; the account's SAQ A appears once it is live (go-live check 1) |
| P2 fake or replayed payment events | An unsigned or repeated event is rejected | PASS | Dec 29: a made-up signature → `400 bad_signature`; Stripe's Resend of a delivered event → `200`, log reason `event_duplicate`, still one payment and one event row. Worker tests (signature, 300 s window, livemode) and database tests (event once) |
| P3 price tampering | A price changed in the browser is ignored | PASS | The browser sends only a price key; the price id and amount come from the server's price list. Stripe charged exactly $10.00 / $5.00. Database test: an event whose amount differs from the price list gives no access (`amount_mismatch`). A second active plan for the same person is refused (`409 checkout_already_active`) |
| P4 access without paying | Opening the success page without paying unlocks nothing | PASS | Dec 29: `/pay/done` with no order and with a made-up order → "not confirmed yet"; access list unchanged. Access appeared only after Stripe's signed `checkout.session.completed` (purchase) and subscription events; a dashboard refund and a cancellation ended it |
| P5 Stripe key leak | No key in the browser bundle or repo; the key can't issue refunds | PASS | Dec 29: the Worker's restricted key (2 permissions: Checkout Sessions and Customer Portal, write) → refund `more_permissions_required` (charge_write), customer list `more_permissions_required` (customer_read). `git grep` for key shapes: only a made-up test value (`admin.test.mjs`, proves the price form refuses a key). Live `app.js`: no `sk_`, `rk_`, `whsec_`. Keys live only in Worker secrets and the password manager; gitleaks before commit and in CI |
| P6 AI moves money | Asking the AI for a refund fails | PASS | The AI tools have no charge, refund or payout tool. Dec 29: `describe` shows payments with no writable columns, `can_add` / `can_edit` / `can_delete` false; reading gives date, kind, amount, currency and product only (no names, emails or Stripe ids); adding a row → refused. Database test: even the owner can't add a payment |
| P7 Stripe account takeover | A test alert reaches you | PASS | One team member (owner, super administrator), passkey and a second 2-step method on. Stripe's security emails ("A new passkey has been added", "A new two-step authentication method has been added") reached the owner's inbox. Alerts for disputes, payouts and bank changes are on (step 2). The sandbox sent no email for the test dispute (go-live check 2) |

## Also proven (not a row of their own)

- **Logs (C4).** A live log of the API Worker through purchase, events, subscription and refusals held only
  request id, method, path, status and reason.
- **Customer view.** A refunded purchase shows as refunded; a plan cancelled at the period end shows its
  end date and that it won't renew; cancelled now, it disappears.
- **Disputes.** The dispute test card's dispute is recorded (`−$10.00`); access stays (the owner decides in Stripe).

## Module off

`shell.local.json` with `"payments": { "enabled": false }` (the template default): the API Worker builds
at 42.98 KiB (52.35 KiB with payments on) with no `STRIPE_LIVE` setting, and the built file contains no
`api.stripe.com`. The payment paths answer 404 in the Worker and are not in the edge allow-list (403).
The database switch (`app_private.module_set('payments', …)`) is off by default; every payment function
refuses while it is off.

## Go-live checks (when an app turns payments on with a live Stripe account)

1. Stripe → Settings → Compliance and documents → My documents: the PCI form shows **SAQ A**.
2. The first real dispute (or a payout / bank-change alert) reaches the owner's email.
3. Create a new restricted key for live mode with the same 2 permissions, a live webhook destination with
   the same events and a new signing secret, `"live": true` in `shell.local.json`; repeat P2 and P5.
4. Choose the payment methods the app wants (Stripe → Settings → Payment methods).
5. Save the customer portal's live settings (cancel at period end).

## Found and fixed during these tests

| Found | Fix |
|---|---|
| "Back to my account" did nothing when the session had ended while on Stripe | Loads the account page fully (sign-in if needed) |
| A paid invoice that arrived before the subscription event had no plan | The invoice names its plan through the subscription's metadata |
| A refunded purchase looked unchanged in "My purchases" | It shows "refunded" / "partly refunded" |
| A cancelled plan didn't say it won't renew; the access list showed keys | "Won't renew" and product names |
| The AI tools' description said payments could be added or edited | Says no (every write was already refused) |

Not fixed (noted): with the dispute test card the dispute arrives before the checkout event, so that
ledger line has no product. Real disputes come days after the payment.
