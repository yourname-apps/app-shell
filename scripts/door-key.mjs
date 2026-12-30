// Creates the door key and gives it to the Workers: `npm run door-key` (first time) or
// `npm run door-key -- --rotate` (change it with no downtime).
// The key is made here, goes straight into Cloudflare's secret store, and is never shown, saved or copied.
// You don't need a copy: if it is ever lost, rotate it. The database gets only its sha256 and the label
// our Workers use when they sign in; those are what this script prints.
import { readFileSync } from 'node:fs';
import { execSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { createInterface } from 'node:readline/promises';
import { CheckError, accountId, checkCloudflare } from './deploy-checks.mjs';
import { DOOR_WORKERS, workerName, sqlOn, sqlAdd } from './door-lib.mjs';
import { doorHash, doorTag } from '../shared/door.js';

const rotate = process.argv.includes('--rotate');
const fail = (m) => { console.error(`\nStopped. ${m}`); process.exit(1); };

let account, env;
try {
  account = accountId(JSON.parse(readFileSync('shell.local.json', 'utf8')).cloudflareAccountId);
  env = { ...process.env, CLOUDFLARE_ACCOUNT_ID: account };
  let who = '';
  try { who = execSync('npx wrangler whoami --json', { encoding: 'utf8', env, stdio: ['ignore', 'pipe', 'pipe'] }); } catch (e) { who = String(e.stdout || ''); }
  console.log(`OK  Cloudflare account: ${checkCloudflare(who, account)}`);
} catch (e) { fail(e instanceof CheckError ? e.message : 'Could not read shell.local.json.'); }

const names = DOOR_WORKERS.map((d) => workerName(readFileSync(`workers/${d}/wrangler.jsonc`, 'utf8')));
const key = randomBytes(32).toString('base64url');          // 256 random bits
const [hash, tag] = [await doorHash(key), await doorTag(key)];
const rl = createInterface({ input: process.stdin, output: process.stdout });

if (rotate) {
  console.log(`\n1) Supabase → SQL Editor. This makes the database accept the new key BESIDE the old one:\n\n${sqlAdd(hash, tag)}\n`);
  if ((await rl.question('Type done when it says "Door key ON (2)": ')).trim().toLowerCase() !== 'done') fail('Nothing was changed in Cloudflare. The old key still works.');
} else if (!/^(y|yes|s|si|sí)$/i.test((await rl.question(`\nCreate the door key in ${names.join(', ')}? (y/N) `)).trim())) fail('Nothing was changed.');
rl.close();

for (const name of names) {
  try {
    execSync(`npx wrangler secret put DOOR_KEY --name ${name}`, { input: key, env, stdio: ['pipe', 'ignore', 'pipe'] });
    console.log(`OK  ${name} has the key`);
  } catch {
    fail(`${name} did not take the key. ${rotate ? 'The database accepts both keys, so nothing is broken.' : 'The database does not ask for a key yet, so nothing is broken.'} Fix the cause and run this again.`);
  }
}
console.log(`\n${rotate ? '2) Wait 2 minutes, then accept ONLY the new key' : 'Last step. Wait 2 minutes, then turn the door on'}. Supabase → SQL Editor:\n\n${sqlOn(hash, tag)}\n`);
console.log("If requests start failing, this turns the door off again:  select app_private.guard_door('{}', '{}');");
