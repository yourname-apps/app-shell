// D1, D7: every call to the database shows the door key, and the key goes nowhere else.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { doorHash, doorTag, doorHeaders, signInHeaders } from '../../shared/door.js';
import { DOOR_WORKERS, workerName, sqlOn, sqlAdd } from '../door-lib.mjs';

const root = new URL('../../', import.meta.url);
const src = (w) => readdirSync(new URL(`workers/${w}/src/`, root)).filter((f) => f.endsWith('.js'))
  .map((f) => [f, readFileSync(new URL(`workers/${w}/src/${f}`, root), 'utf8')]);

test('without a key nothing is added; with one, the database gets the key and the sign-in only a label', async () => {
  assert.deepEqual([doorHeaders({}), await signInHeaders({})], [{}, {}]);
  const env = { DOOR_KEY: 'k'.repeat(43) };
  assert.deepEqual(doorHeaders(env), { 'x-door-key': env.DOOR_KEY });
  const label = (await signInHeaders(env))['user-agent'];
  assert.match(label, /^app-shell\/[0-9a-f]{32}$/);
  assert.ok(!label.includes(env.DOOR_KEY) && !(await doorHash(env.DOOR_KEY)).includes(label.slice(10)), 'the label is neither the key nor part of its hash');
});

test('the hash is the plain sha256 the database computes', async () => {
  assert.equal(await doorHash('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('every Worker that talks to the database is on the list, and every call it makes shows the key', () => {
  const found = readdirSync(new URL('workers/', root)).filter((w) => src(w).some(([, t]) => t.includes('/rest/v1/')));
  assert.deepEqual(found.sort(), [...DOOR_WORKERS].sort());
  for (const w of DOOR_WORKERS) for (const [f, t] of src(w)) {
    // each fetch to the Data API: the key must be added in that same call
    for (const part of t.split('fetch(`${env.SUPABASE_URL}/rest/v1/').slice(1)) assert.match(part.slice(0, 420), /doorHeaders\(env\)/, `${w}/${f}`);
    // each service sign-in carries the label, and never the key itself
    for (const part of t.split('fetch(`${env.SUPABASE_URL}/auth/v1/').slice(1)) {
      const call = part.slice(0, 330);
      assert.match(call, /signInHeaders\(env\)/, `${w}/${f}`);
      assert.doesNotMatch(call, /doorHeaders/, `${w}/${f}`);
    }
    assert.doesNotMatch(t, /DOOR_KEY(?!.*Worker secret)/, `${w}/${f} uses the key directly instead of shared/door.js`);
  }
});

test('the SQL lines hold only the hash and the label, and odd input stops', async () => {
  const [h, t] = [await doorHash('x'), await doorTag('x')];
  assert.equal(sqlOn(h, t), `select app_private.guard_door('{${h}}', '{${t}}');`);
  assert.match(sqlAdd(h, t), /door_hashes \|\| '[0-9a-f]{64}'::text/);
  for (const bad of [["x'); drop table a; --", t], [h, 'curl/8'], ['', '']]) assert.throws(() => sqlOn(...bad));
  assert.equal(workerName('{\n  // c\n  "name": "my-app-api-worker",  // x\n'), 'my-app-api-worker');
});
