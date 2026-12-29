// The payments module, switched OFF (the default). scripts/deploy.mjs builds the API Worker with this file in
// place of payments.js unless shell.local.json says { "payments": { "enabled": true } }, so the deployed Worker
// contains no payment code at all: /auth/pay/* and /hooks/stripe answer 404.
// The empty names below only keep the build quiet; index.js and auth.js check `enabled` before using them.
export const enabled = false;
export const handlePay = null;
export const stripeWebhook = null;
export const payDaily = null;
