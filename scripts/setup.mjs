// Turns a copy of the template into your app: `npm run setup`.
// It asks for the app's name and settings, shows every change, and saves only if you say yes.
//   - names go into the code (Workers, queues, page titles, emails, README): you commit those
//   - settings go into shell.local.json, which git ignores
// It never asks for a password or a secret key, never touches a server, and never commits or deploys.
// Run it again any time: Enter keeps a saved value, so you can stop and continue later.
// Options: --check (only show what is ready and what is missing).
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { execSync } from 'node:child_process';
import { createInterface } from 'node:readline';
import { repoFromRemote } from './deploy-checks.mjs';
import { SETTINGS, SetupError, appName, appSlug, suggestSlug, cleanSetting, savedSetting, buildLocal, planRename } from './setup-lib.mjs';

const LOCAL = 'shell.local.json', CONFIG = 'shell.config.json';
const read = (f) => readFileSync(f, 'utf8').replace(/\r\n/g, '\n');
const stop = (msg) => { console.error(`\n${msg}`); process.exit(1); };
const tool = (cmd) => { try { return execSync(cmd, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim(); } catch { return null; } };

if (!existsSync(CONFIG) || !existsSync('shell.local.example.json')) stop('Run this from the app\'s main folder (the one with package.json).');
let config, example, local = {};
try {
  config = JSON.parse(read(CONFIG)); example = JSON.parse(read('shell.local.example.json'));
  if (existsSync(LOCAL)) local = JSON.parse(read(LOCAL));
} catch (e) { stop(`A settings file can't be read: ${e.message}\nNothing was changed.`); }
const current = config.app;

function status(values, app) {
  console.log(`\nApp name: ${app.slug ? `${app.name} (${app.slug})` : 'not set yet'}`);
  let missing = 0;
  for (const [key, s] of Object.entries(SETTINGS)) {
    const v = savedSetting(values, key);
    if (!v) missing += 1;
    console.log(`  ${v ? 'OK     ' : 'MISSING'}  ${key}${v ? '' : `: ${s.ask} (${s.where})`}`);
  }
  return missing;
}

if (process.argv.includes('--check')) process.exit(status(local, current) || !current.slug ? 1 : 0);

// The template must stay empty, so setup only runs in a copy.
const remote = tool('git remote get-url origin');
let repo = null;
try { repo = remote && repoFromRemote(remote); } catch { /* another host: fine, it isn't the template */ }
if (repo && repo.toLowerCase() === config.template.repo.toLowerCase()) {
  stop(`This folder is the TEMPLATE (${repo}), not an app, so nothing was changed.\n`
    + 'Make a copy first, then run setup inside the copy (docs/new-app.md):\n\n'
    + `  gh repo create YOUR-ORG/my-app --private --template ${config.template.repo} --clone\n  cd my-app\n  npm ci\n  npm run setup`);
}
if (tool('git status --porcelain')) stop('There are changes that aren\'t committed yet. Commit or undo them first, so you can see exactly what setup changes.\nNothing was changed.');

// ---- Questions -----------------------------------------------------------------------------------
const rl = createInterface({ input: process.stdin, output: process.stdout });
const lines = [], waiting = [];
let closed = false;
rl.on('line', (l) => { const w = waiting.shift(); if (w) w(l); else lines.push(l); });
rl.on('close', () => { closed = true; while (waiting.length) waiting.shift()(null); });
async function ask(question) {
  process.stdout.write(question);
  const answer = lines.length ? lines.shift() : closed ? null : await new Promise((r) => waiting.push(r));
  if (answer === null) stop('Stopped. Nothing was saved.');
  return answer.trim();
}
/** Asks until the answer is valid. Enter keeps `saved`; with nothing saved, Enter means "later" if allowed. */
async function askFor(question, clean, saved, later) {
  for (;;) {
    const a = await ask(`${question}${saved ? ` [${saved}]` : later ? ' [Enter = later]' : ''}: `);
    if (!a && saved) return saved;
    if (!a && later) return null;
    try { return clean(a); } catch (e) { if (!(e instanceof SetupError)) throw e; console.log(`  ✗ ${e.message}`); }
  }
}
const yes = async (q) => /^(y|yes|s|si|sí)$/i.test(await ask(`${q} (y/N) `));

console.log('Set up a new app. Nothing is saved until you say yes at the end.');
console.log('Never type a password or a secret key here: this only needs names and settings.\n');

const missingTools = [['git', 'git --version'], ['GitHub CLI', 'gh --version'], ['gitleaks', 'gitleaks version'], ['Supabase CLI', 'supabase --version'], ['Docker', 'docker --version']]
  .filter(([, cmd]) => tool(cmd) === null).map(([n]) => n);
console.log(missingTools.length ? `Tools missing on this laptop: ${missingTools.join(', ')} (docs/settings.md, section 13). You can go on and install them later.\n` : 'Tools: all installed.\n');

console.log('1) Names');
const name = await askFor('Name people will see (for example My App)', appName, current.slug ? current.name : null);
const slug = await askFor('Short name for the servers', appSlug, current.slug || (() => { try { return appSlug(suggestSlug(name)); } catch { return null; } })());

console.log('\n2) Settings');
const answers = {};
for (const [key, s] of Object.entries(SETTINGS)) {
  let saved = savedSetting(local, key);
  if (key === 'cloudflareAccountId' && !saved && existsSync('node_modules/wrangler')) {
    // Signed in already? Offer that account, but never assume it: it could be another company's.
    try {
      const out = tool('npx wrangler whoami --json') || '';
      const who = JSON.parse(out.slice(out.indexOf('{')));
      if (who.loggedIn && who.accounts.length === 1 && await yes(`You are signed in to Cloudflare as "${who.accounts[0].name}". Is that THIS app's account?`)) saved = cleanSetting(key, who.accounts[0].id);
    } catch (e) { if (!(e instanceof SyntaxError || e instanceof TypeError || e instanceof SetupError)) throw e; }
  }
  const v = await askFor(`${s.ask}\n  (${s.where})`, (a) => cleanSetting(key, a), saved, true);
  if (v) answers[key] = v;
}

// ---- Show, then save -----------------------------------------------------------------------------
const next = buildLocal(example, local, answers);
let plan;
try { plan = planRename(read, current, { name, slug }); } catch (e) { if (!(e instanceof SetupError)) throw e; stop(e.message); }

console.log(`\n3) Changes\n\nIn the code (${Object.keys(plan.files).length + (plan.changes.length ? 1 : 0)} files, you commit these):`);
if (!plan.changes.length) console.log('  none');
let last = '';
const short = (t) => { const one = t.replace(/\s+/g, ' '); return one.length > 90 ? `${one.slice(0, 87)}...` : one; };
for (const c of plan.changes) {
  if (c.file !== last) console.log(`  ${c.file}`);
  last = c.file;
  console.log(`    - ${short(c.from)}\n    + ${short(c.to)}`);
}
const changed = Object.keys(next).filter((k) => JSON.stringify(next[k]) !== JSON.stringify(local[k]));
console.log(`\nIn ${LOCAL} (git ignores this file):`);
const real = changed.filter((k) => !SETTINGS[k] || savedSetting(next, k));   // example text isn't worth showing
console.log(real.length ? real.map((k) => `  ${k}: ${JSON.stringify(next[k])}`).join('\n') : '  nothing new');

if (!plan.changes.length && !changed.length) { status(next, { name, slug }); rl.close(); console.log('\nEverything was already saved.'); process.exit(0); }
if (!await yes('\nSave these changes?')) stop('Nothing was saved.');
rl.close();

for (const [file, text] of Object.entries(plan.files)) writeFileSync(file, text);
if (plan.changes.length) {
  config.app = { name, slug };
  writeFileSync(CONFIG, read(CONFIG).replace(/"app": \{[^}]*\}/, () => `"app": { "name": ${JSON.stringify(name)}, "slug": "${slug}" }`));
}
if (changed.length) writeFileSync(LOCAL, JSON.stringify(next, null, 2) + '\n');
tool('git config core.hooksPath .githooks');   // turns on the secret scan before every commit

console.log('\nSaved.');
const missing = status(next, { name, slug });
console.log('\nNext:');
if (plan.changes.length) console.log(`  git diff                          # look at the changes\n  git switch -c setup/names\n  git add -A\n  git commit -m "Name the app"\n  then push and open a pull request`);
console.log(missing ? `  Get the ${missing} missing setting${missing > 1 ? 's' : ''} (docs/new-app.md says when), then run npm run setup again.` : '  All settings are in. Rehearse with: npm run deploy:dry');
