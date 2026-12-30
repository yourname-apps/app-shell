// D1 and D7, live: acts like a thief who has a service account's password but not the door key.
// Run: node checks/p10-door.mjs      It asks for three values at hidden prompts; nothing is saved or shown.
// Expect: the sign-in works, the database refuses the request, and the guard raises a RED event
// "service_password_used" (in observe mode it only tells). Changes nothing else.
import { readFileSync } from 'node:fs';

const base = String(JSON.parse(readFileSync('shell.local.json', 'utf8')).supabaseUrl || '').replace(/\/+$/, '');
if (!/^https:\/\/[a-z0-9]+\.supabase\.co$/.test(base)) { console.error('shell.local.json: supabaseUrl is missing.'); process.exit(1); }
if (!process.stdin.isTTY) { console.error('Run this in a normal terminal window.'); process.exit(1); }

function hidden(question) {
  return new Promise((done) => {
    process.stdout.write(question);
    let value = '';
    const { stdin } = process;
    stdin.setRawMode(true); stdin.resume(); stdin.setEncoding('utf8');
    const on = (text) => {
      for (const c of text) {
        if (c === '\u0003') { process.stdout.write('\n'); process.exit(1); }          // Ctrl+C
        if (c === '\r' || c === '\n') { stdin.setRawMode(false); stdin.pause(); stdin.off('data', on); process.stdout.write('\n'); return done(value.trim()); }
        if (c === '\u007f' || c === '\b') value = value.slice(0, -1); else if (c >= ' ') value += c;
      }
    };
    stdin.on('data', on);
  });
}
const line = (ok, text) => { console.log(`${ok ? 'PASS' : 'FAIL'}  ${text}`); if (!ok) process.exitCode = 1; };

const apikey = await hidden('Supabase publishable key (hidden): ');
const email = await hidden('ai-reader email (hidden): ');
const password = await hidden('ai-reader password (hidden): ');

const s = await fetch(`${base}/auth/v1/token?grant_type=password`, { method: 'POST',
  headers: { apikey, 'content-type': 'application/json', 'user-agent': 'p10-door-check' }, body: JSON.stringify({ email, password }) });
if (!s.ok) { console.error(`The sign-in was refused (${s.status}). Check the three values and run it again.`); process.exit(1); }
const token = (await s.json()).access_token;
console.log('Signed in with the stolen password, as a thief would.');

const call = async (extra = {}) => {
  const r = await fetch(`${base}/rest/v1/rpc/ai_describe`, { method: 'POST',
    headers: { apikey, authorization: `Bearer ${token}`, 'content-type': 'application/json', ...extra }, body: JSON.stringify({ p_staff: 'nobody@example.com' }) });
  const j = await r.json().catch(() => ({}));
  return { status: r.status, code: j && j.code };
};
const none = await call();
line(none.status === 403 && none.code === 'PT403', `D1: a valid token without the door key is refused at the door (got ${none.status} ${none.code || ''})`);
const wrong = await call({ 'x-door-key': 'a-wrong-key' });
line(wrong.status === 403 && wrong.code === 'PT403', `D1: a wrong door key is refused too (got ${wrong.status} ${wrong.code || ''})`);
console.log("D7: now look in the SQL Editor:  select at, level, code, action from app_private.guard_events order by id desc limit 5;");
console.log('    Expect a red "service_password_used" from this minute.');
