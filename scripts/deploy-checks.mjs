// Safety checks that run before `npm run deploy` changes anything:
//   1) Cloudflare: the signed-in login can use the account named in shell.local.json
//   2) Supabase: this folder is linked to the project named in shell.local.json (when migrations will be pushed)
//   3) GitHub: this is exactly what main holds, and every CI check passed on it
// Why: each company has its own accounts, so a deploy from the wrong window must stop, not land in
// another company's app. And a private repo on GitHub's free plan can't block a bad merge, so the
// deploy is where a red check stops.
// Each function here only decides; deploy.mjs collects the facts. That keeps them easy to test
// (scripts/test/deploy-checks.test.mjs). A fact that is missing or unreadable is always a "no".

// The CI jobs that must be green. The test compares this list with .github/workflows/ci.yml.
export const REQUIRED_CHECKS = ['secret-scan', 'database-tests', 'worker-tests', 'tools-tests', 'admin-tests', 'jobs-tests', 'app-tests'];

export class CheckError extends Error {}
const no = (message) => { throw new CheckError(message); };

/** A Cloudflare account id: 32 letters and digits (not a secret, but specific to one account). */
export function accountId(value) {
  const id = String(value ?? '').trim().toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(id)) {
    no('shell.local.json: set "cloudflareAccountId" to this app\'s Cloudflare account id (32 letters and digits). '
      + 'While signed in to the right account, `npx wrangler whoami` shows it.');
  }
  return id;
}

/** 1) `text` is what `wrangler whoami --json` printed. Returns the account's name. */
export function checkCloudflare(text, wantedId) {
  let who;
  try { who = JSON.parse(text.slice(text.indexOf('{'))); } catch { who = null; }
  if (!who || who.loggedIn !== true) no('Cloudflare: not signed in. Run the `npx wrangler login` line from docs/settings.md, then try again.');
  const accounts = Array.isArray(who.accounts) ? who.accounts : [];
  const match = accounts.find((a) => a && String(a.id).toLowerCase() === wantedId);
  if (!match) {
    no(`Cloudflare: WRONG ACCOUNT. You are signed in to ${accounts.map((a) => `"${a.name}"`).join(', ') || 'no account'}, `
      + 'which is not the "cloudflareAccountId" in shell.local.json. Run `npx wrangler logout`, then sign in as this app\'s company.');
  }
  return match.name;
}

/** 2) `linked` is the text of supabase/.temp/project-ref (null if missing); `envRef` is SUPABASE_PROJECT_ID. */
export function checkSupabase(linked, supabaseUrl, envRef) {
  const wanted = new URL(supabaseUrl).hostname.split('.')[0];
  const ref = String(linked ?? '').trim();
  if (!ref) no(`Supabase: this folder is not linked to a project. Run \`supabase link --project-ref ${wanted}\`, then try again.`);
  if (ref !== wanted) {
    no(`Supabase: WRONG PROJECT. This folder is linked to ${ref}, but shell.local.json names ${wanted}. `
      + `Nothing was changed. If shell.local.json is right, run \`supabase link --project-ref ${wanted}\`.`);
  }
  // The Supabase CLI lets this variable replace the link, so a leftover value could redirect the push.
  if (envRef && envRef !== wanted) no(`Supabase: the variable SUPABASE_PROJECT_ID points to another project (${envRef}). Clear it, then try again.`);
  return ref;
}

/** "owner/name" from the address of the git remote (https or ssh). */
export function repoFromRemote(url) {
  const m = /^(?:https:\/\/(?:[^@/]+@)?github\.com\/|(?:ssh:\/\/)?git@github\.com[:/])([\w.-]+)\/([\w.-]+?)(?:\.git)?\/?$/.exec(String(url).trim());
  if (!m) no('GitHub: this folder\'s "origin" is not a GitHub repository.');
  return `${m[1]}/${m[2]}`;
}

/** 3a) Only what main holds may go live: no unsaved changes, no other branch, nothing behind. */
export function checkGit({ changes, head, main }) {
  if (changes.trim()) no('Git: there are changes that are not in main yet. Commit and merge them (or undo them), then deploy from main.');
  if (!head || head !== main) no('Git: this is not the latest main. Run `git switch main` and `git pull`, then try again.');
}

/** 3b) `runs` is GitHub's list of check runs for that commit. The newest run of each name decides. */
export function checkCi(runs, required = REQUIRED_CHECKS) {
  const problems = [];
  for (const name of required) {
    const newest = (Array.isArray(runs) ? runs : [])
      .filter((r) => r && r.name === name && r.app && r.app.slug === 'github-actions')
      .sort((a, b) => b.id - a.id)[0];
    if (!newest) problems.push(`${name}: has not run`);
    else if (newest.status !== 'completed') problems.push(`${name}: still running`);
    else if (newest.conclusion !== 'success') problems.push(`${name}: ${newest.conclusion}`);
  }
  if (problems.length) {
    no(`GitHub: main is not all green, so nothing was deployed.\n  ${problems.join('\n  ')}\n`
      + 'Just merged? Wait a few minutes for the checks. Otherwise fix main with a pull request.');
  }
  return required.length;
}
