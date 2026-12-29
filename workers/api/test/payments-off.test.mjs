// Payments module OFF (the default): the payment paths answer 404 and nothing is called.
// Runs with node --conditions=payments-off, so '#payments' is payments-off.js, as in the deployed Worker.
// Run with: npm run test:worker
import { test } from 'node:test';
import assert from 'node:assert/strict';

import worker from '../src/index.js';
import * as pay from '#payments';

test('the off module is really the off one', () => { assert.equal(pay.enabled, false); assert.equal(pay.handlePay, null); });

test('with payments off, /hooks/stripe and /auth/pay/* answer 404 without calling anything', async () => {
  const realFetch = globalThis.fetch; const realLog = console.log;
  let fetched = 0; globalThis.fetch = async () => { fetched++; throw new Error('no network expected'); };
  console.log = () => {};
  try {
    const env = { APP_ORIGIN: 'https://app.example.com' };
    const hook = await worker.fetch(new Request('https://api.example.com/hooks/stripe', { method: 'POST', body: '{}',
      headers: { 'stripe-signature': 't=1,v1=00' } }), env, {});
    assert.equal(hook.status, 404);
    for (const p of ['/auth/pay/prices', '/auth/pay/checkout']) {
      const r = await worker.fetch(new Request(`https://api.example.com${p}`, { method: p.endsWith('prices') ? 'GET' : 'POST',
        headers: { origin: 'https://app.example.com', 'content-type': 'application/json' }, body: p.endsWith('prices') ? undefined : '{}' }), env, {});
      assert.equal(r.status, 404, p);
    }
    assert.equal(fetched, 0);
  } finally { globalThis.fetch = realFetch; console.log = realLog; }
});
