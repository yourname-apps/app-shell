// Tests for the deploy command's safety checks. Offline. Run: npm run test:deploy
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { REQUIRED_CHECKS, CheckError, accountId, checkCloudflare, checkSupabase, checkGit, checkCi, repoFromRemote } from '../deploy-checks.mjs';

const A = 'a'.repeat(32), B = 'b'.repeat(32), SHA = '1'.repeat(40);
const stops = (fn, pattern) => assert.throws(fn, (e) => e instanceof CheckError && pattern.test(e.message));
const who = (accounts, loggedIn = true) => JSON.stringify({ loggedIn, accounts });

test('the Cloudflare account id must be a real one, not the example text', () => {
  assert.equal(accountId(` ${A.toUpperCase()} `), A);
  for (const bad of [undefined, '', 'YOUR-CLOUDFLARE-ACCOUNT-ID', 'abc', A + '0']) stops(() => accountId(bad), /cloudflareAccountId/);
});

test('Cloudflare: the right account passes; another company\'s account stops', () => {
  assert.equal(checkCloudflare(who([{ id: A, name: 'One' }]), A), 'One');
  assert.equal(checkCloudflare(who([{ id: B, name: 'Two' }, { id: A, name: 'One' }]), A), 'One');
  stops(() => checkCloudflare(who([{ id: B, name: 'Two' }]), A), /WRONG ACCOUNT.*"Two"/);
  stops(() => checkCloudflare(who([]), A), /WRONG ACCOUNT/);
});

test('Cloudflare: signed out, or an answer that can\'t be read, stops', () => {
  for (const t of ['', 'not json', who([{ id: A, name: 'One' }], false), '{"accounts":[]}']) stops(() => checkCloudflare(t, A), /not signed in/);
});

test('Supabase: the linked project must be the one in the settings', () => {
  const url = 'https://projectone.supabase.co';
  assert.equal(checkSupabase('projectone\n', url), 'projectone');
  stops(() => checkSupabase('projecttwo', url), /WRONG PROJECT.*projecttwo.*projectone/);
  stops(() => checkSupabase(null, url), /not linked/);
  stops(() => checkSupabase('', url), /not linked/);
});

test('Supabase: a leftover SUPABASE_PROJECT_ID can\'t redirect the push', () => {
  const url = 'https://projectone.supabase.co';
  stops(() => checkSupabase('projectone', url, 'projecttwo'), /SUPABASE_PROJECT_ID/);
  assert.equal(checkSupabase('projectone', url, 'projectone'), 'projectone');
});

test('Git: only a clean, up-to-date main can be deployed', () => {
  checkGit({ changes: '', head: SHA, main: SHA });
  stops(() => checkGit({ changes: ' M a.js\n', head: SHA, main: SHA }), /not in main yet/);
  stops(() => checkGit({ changes: '', head: SHA, main: '2'.repeat(40) }), /not the latest main/);
  stops(() => checkGit({ changes: '', head: '', main: '' }), /not the latest main/);
});

const run = (name, o = {}) => ({ id: 1, name, status: 'completed', conclusion: 'success', app: { slug: 'github-actions' }, ...o });
const all = () => REQUIRED_CHECKS.map((n) => run(n));

test('CI: every required check must be green', () => {
  assert.equal(checkCi(all()), 7);
  for (const name of REQUIRED_CHECKS) {
    stops(() => checkCi(all().filter((r) => r.name !== name)), new RegExp(`${name}: has not run`));
    stops(() => checkCi(all().map((r) => (r.name === name ? run(name, { conclusion: 'failure' }) : r))), new RegExp(`${name}: failure`));
  }
  stops(() => checkCi(all().map((r) => run(r.name, { conclusion: 'skipped' }))), /skipped/);
  stops(() => checkCi(all().map((r) => run(r.name, { status: 'in_progress', conclusion: null }))), /still running/);
  for (const none of [undefined, null, []]) stops(() => checkCi(none), /has not run/);
});

test('CI: the newest run decides, and only GitHub Actions counts', () => {
  assert.equal(checkCi([run('app-tests', { id: 0, conclusion: 'failure' }), ...all()]), 7);
  stops(() => checkCi([...all(), run('app-tests', { id: 9, conclusion: 'failure' })]), /app-tests: failure/);
  stops(() => checkCi(all().map((r) => ({ ...r, app: { slug: 'someone-else' } }))), /has not run/);
});

test('the list of required checks is the list of jobs in ci.yml', () => {
  const yml = readFileSync(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const jobs = [...yml.slice(yml.indexOf('\njobs:')).matchAll(/^ {2}([\w-]+):\s*$/gm)].map((m) => m[1]);
  assert.deepEqual(jobs, REQUIRED_CHECKS);
});

test('every test file in the repo is run by CI', () => {
  const pkg = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8')).scripts;
  const yml = readFileSync(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  for (const name of Object.keys(pkg).filter((n) => n.startsWith('test:'))) assert.ok(yml.includes(`npm run ${name}`), `${name} is not run by CI`);
  for (const f of ['index', 'auth', 'payments', 'payments-off'].map((n) => `workers/api/test/${n}.test.mjs`)) assert.ok(pkg['test:worker'].includes(f), f);
});

test('the repository name is read from https and ssh addresses, and nothing else', () => {
  for (const u of ['https://github.com/acme/my-app.git', 'https://github.com/acme/my-app', 'git@github.com:acme/my-app.git', 'ssh://git@github.com/acme/my-app.git\n']) {
    assert.equal(repoFromRemote(u), 'acme/my-app');
  }
  for (const u of ['', 'https://gitlab.com/a/b', 'https://github.com/a/b/c', 'https://github.com/a/b;echo x', 'https://evil.com/github.com/a/b']) stops(() => repoFromRemote(u), /not a GitHub/);
});
